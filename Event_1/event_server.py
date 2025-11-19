"""
HTTP Event Stream Server
Runs the event generator and exposes events via HTTP endpoint
"""

import json
import random
import threading
import queue
import time
from datetime import datetime
from flask import Flask, Response, jsonify
from event_generator import EventGenerator, UserGenerator, Config, asdict, RateController

app = Flask(__name__)

# Event queue for streaming
event_queue = queue.Queue(maxsize=1000)

# Statistics
stats = {
    'total_events': 0,
    'events_per_second': 0,
    'start_time': None,
    'users_count': 0,
    'last_event_time': None
}


class StreamingEventGenerator:
    """Event generator that pushes to queue instead of file"""
    
    def __init__(self, users):
        self.generator = EventGenerator(users)
        self.running = False
        self.thread = None
        self.rate_controller = RateController()
        
    def emit_event(self, event):
        """Override to push to queue instead of file"""
        event_dict = asdict(event)
        
        try:
            event_queue.put(event_dict, block=False)
            stats['total_events'] += 1
            stats['last_event_time'] = datetime.utcnow().isoformat() + 'Z'
        except queue.Full:
            # Queue full, drop oldest
            try:
                event_queue.get_nowait()
                event_queue.put(event_dict, block=False)
            except:
                pass
    
    def run_generator(self):
        """Run event generation loop"""
        print("🚀 Event generator started")
        
        tick_count = 0
        last_stat_time = time.time()
        events_since_last_stat = 0
        now = time.time()
        next_event_ts = now + self.rate_controller.sample_interarrival(self.generator.get_activity_multiplier())
        
        while self.running:
            tick_start = time.time()
            tick_count += 1
            
            # Update rate state
            self.rate_controller.rollover_states()

            # Emit due events (allows zero events during silence/idle)
            now = time.time()
            while self.running and now >= next_event_ts:
                active_users = [u for u in self.generator.users if self.generator.is_user_active_now(u)]
                if not active_users:
                    active_users = random.sample(self.generator.users, min(10, len(self.generator.users)))

                user = random.choice(active_users)
                events = self.generator.generate_event_with_anomalies(user)

                for event in events:
                    self.emit_event(event)
                    events_since_last_stat += 1

                next_event_ts = now + self.rate_controller.sample_interarrival(self.generator.get_activity_multiplier())
                now = time.time()
            
            # Update stats every second
            current_time = time.time()
            if current_time - last_stat_time >= 1.0:
                stats['events_per_second'] = events_since_last_stat / (current_time - last_stat_time)
                events_since_last_stat = 0
                last_stat_time = current_time
            
            # Status update every 30 seconds
            if tick_count % 30 == 0:
                print(f"[{tick_count}s] Generated {stats['total_events']} events "
                      f"({stats['events_per_second']:.1f} events/sec) - Queue: {event_queue.qsize()}")
            
            # Sleep for remainder of tick
            tick_elapsed = time.time() - tick_start
            sleep_time = max(0, Config.TICK_INTERVAL - tick_elapsed)
            time.sleep(sleep_time)
    
    def start(self):
        """Start the generator in background thread"""
        if not self.running:
            self.running = True
            self.thread = threading.Thread(target=self.run_generator, daemon=True)
            self.thread.start()
            stats['start_time'] = datetime.utcnow().isoformat() + 'Z'
    
    def stop(self):
        """Stop the generator"""
        self.running = False
        if self.thread:
            self.thread.join(timeout=5)


# Initialize generator
print("Initializing SIEM Event Generator...")
print(f"Generating {Config.NUM_USERS} user profiles...")
users = UserGenerator.generate_users(Config.NUM_USERS)
print(f"✓ Created {len(users)} users")

streaming_gen = StreamingEventGenerator(users)
stats['users_count'] = len(users)


# ============================================================================
# API ENDPOINTS
# ============================================================================

@app.route('/')
def index():
    """API documentation"""
    return jsonify({
        'service': 'SIEM Event Generator',
        'version': '1.0',
        'endpoints': {
            '/events/stream': 'Server-Sent Events stream (real-time)',
            '/events/batch': 'Get batch of recent events (JSON array)',
            '/stats': 'Generator statistics',
            '/health': 'Health check'
        },
        'config': {
            'users': Config.NUM_USERS,
            'events_per_second': Config.EVENTS_PER_SECOND,
            'anomaly_rate': Config.ANOMALY_RATE
        }
    })


@app.route('/health')
def health():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'running': streaming_gen.running,
        'timestamp': datetime.utcnow().isoformat() + 'Z'
    })


@app.route('/stats')
def get_stats():
    """Get generator statistics"""
    uptime = 0
    if stats['start_time']:
        start = datetime.fromisoformat(stats['start_time'].replace('Z', ''))
        uptime = (datetime.utcnow() - start).total_seconds()
    
    return jsonify({
        'total_events': stats['total_events'],
        'events_per_second': round(stats['events_per_second'], 2),
        'start_time': stats['start_time'],
        'uptime_seconds': round(uptime, 1),
        'users_count': stats['users_count'],
        'last_event_time': stats['last_event_time'],
        'queue_size': event_queue.qsize(),
        'config': {
            'num_users': Config.NUM_USERS,
            'target_rate': Config.EVENTS_PER_SECOND,
            'anomaly_rate': Config.ANOMALY_RATE
        }
    })


@app.route('/events/stream')
def event_stream():
    """Server-Sent Events stream for real-time event delivery"""
    
    def generate():
        """Generator function for SSE"""
        # Send initial connection message
        yield f"data: {json.dumps({'type': 'connected', 'timestamp': datetime.utcnow().isoformat() + 'Z'})}\n\n"
        
        # Stream events from queue
        while True:
            try:
                # Get event from queue with timeout
                event = event_queue.get(timeout=1.0)
                yield f"data: {json.dumps(event)}\n\n"
            except queue.Empty:
                # Send keepalive
                yield f": keepalive\n\n"
            except GeneratorExit:
                break
    
    return Response(generate(), mimetype='text/event-stream',
                   headers={
                       'Cache-Control': 'no-cache',
                       'X-Accel-Buffering': 'no'
                   })


@app.route('/events/batch')
def get_batch():
    """Get a batch of recent events (non-streaming)"""
    batch_size = 100
    events = []
    
    # Drain up to batch_size events from queue
    for _ in range(batch_size):
        try:
            event = event_queue.get_nowait()
            events.append(event)
        except queue.Empty:
            break
    
    return jsonify({
        'count': len(events),
        'events': events,
        'timestamp': datetime.utcnow().isoformat() + 'Z'
    })


@app.route('/events/single')
def get_single():
    """Get a single event"""
    try:
        event = event_queue.get(timeout=2.0)
        return jsonify(event)
    except queue.Empty:
        return jsonify({'error': 'No events available'}), 404


# ============================================================================
# MAIN
# ============================================================================

def main():
    """Start the server"""
    print("\n" + "="*70)
    print("  SIEM Event Generator - HTTP Server")
    print("="*70)
    print(f"Users: {len(users)}")
    print(f"Target rate: {Config.EVENTS_PER_SECOND} events/second")
    print(f"Anomaly rate: {Config.ANOMALY_RATE * 100}%")
    print("="*70 + "\n")
    
    # Start event generator
    streaming_gen.start()
    
    # Start Flask server
    print("🌐 Starting HTTP server on port 8080...")
    print("\n📡 Endpoints:")
    print("   http://0.0.0.0:8080/              - API info")
    print("   http://0.0.0.0:8080/events/stream - Real-time SSE stream")
    print("   http://0.0.0.0:8080/events/batch  - Batch of events")
    print("   http://0.0.0.0:8080/stats         - Statistics")
    print("   http://0.0.0.0:8080/health        - Health check")
    print("\n✨ Server ready!\n")
    
    app.run(host='0.0.0.0', port=8080, threaded=True)


if __name__ == '__main__':
    main()
