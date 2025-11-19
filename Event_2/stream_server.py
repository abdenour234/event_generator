"""
HTTP SSE Stream Server for Event_2
Streams generated authentication events via Server-Sent Events
"""

import json
import os
import sys
import time
import random
import uuid
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Tuple
from collections import defaultdict
from math import radians, sin, cos, sqrt, atan2


# Import from event_generator (we'll use the same classes)
# Configuration for streaming
class StreamConfig:
    PORT = int(os.getenv('PORT', 8081))
    HOST = os.getenv('HOST', '0.0.0.0')
    EVENTS_PER_SECOND = 0.5  # Reduced from 2.0 to match Event_1's slower rate
    NUM_USERS = 10           # Reduced from 30 to 10


# ============================================================================
# SIMPLIFIED CONFIG FOR STREAMING
# ============================================================================

class Config:
    """Global configuration for event generation"""
    NUM_USERS = StreamConfig.NUM_USERS
    
    # Event type distribution (must sum to 100) - French names
    EVENT_TYPE_DISTRIBUTION = {
        'connexion_reussie': 70,
        'connexion_echouee': 15,
        'reinitialisation': 3,
        'defi_otp': 2,
        'acces_donnees': 10
    }
    
    ANOMALY_RATE = 0.05
    ANOMALY_DISTRIBUTION = {
        'voyageimpossible': 30,
        'connexionvpn': 20,
        'forcageidentifiants': 20,
        'multiplesappareils': 16,
        'exfiltration': 14
    }
    
    SESSION_TIMEOUT_MINUTES = 60
    MAX_FAILED_ATTEMPTS_BEFORE_LOCKOUT = 5
    LOCKOUT_DURATION_MINUTES = 30
    IMPOSSIBLE_TRAVEL_SPEED_KMPH = 500
    
    DEVICE_TYPE_DISTRIBUTION = {
        'smartphone': 45,
        'ordinateur': 40,
        'tablette': 15
    }
    
    OS_DISTRIBUTION = {
        'smartphone': {'Android': 55, 'iOS': 45},
        'ordinateur': {'Windows': 60, 'macOS': 25, 'Linux': 15},
        'tablette': {'iPadOS': 55, 'Android': 45}
    }
    
    COUNTRY_DISTRIBUTION = {
        'FR': 35, 'BE': 20, 'CH': 15, 'DE': 10,
        'ES': 8, 'IT': 5, 'NL': 4, 'LU': 3
    }
    
    AUTH_METHOD_DISTRIBUTION = {
        'motdepasse': 65,
        'doublfacteur': 25,
        'biometrique': 10
    }


@dataclass
class AuthEvent:
    """Authentication event with Event_2 schema"""
    id_evenement: str
    horodatage: str
    identifiant_utilisateur: str
    adresse_ip: str
    pays: str
    type_appareil: str
    systeme_exploitation: str
    type_evenement: str
    id_session: Optional[str]
    latitude: float
    longitude: float
    latence_requete_ms: int
    methode_authentification: str
    age_compte_jours: int
    utilise_vpn: bool
    empreinte_appareil: str


class GeoData:
    """Geographic and IP data provider"""
    
    COUNTRY_COORDS = {
        'FR': (48.8566, 2.3522), 'BE': (50.8503, 4.3517),
        'CH': (46.9480, 7.4474), 'DE': (52.5200, 13.4050),
        'ES': (40.4168, -3.7038), 'IT': (41.9028, 12.4964),
        'NL': (52.3676, 4.9041), 'LU': (49.6116, 6.1319)
    }
    
    IP_RANGES = {
        'FR': ['80.10.20', '80.11.21'], 'BE': ['81.20.30', '81.21.31'],
        'CH': ['82.30.40', '82.31.41'], 'DE': ['83.40.50', '83.41.51'],
        'ES': ['84.50.60', '84.51.61'], 'IT': ['85.60.70', '85.61.71'],
        'NL': ['86.70.80', '86.71.81'], 'LU': ['87.80.90', '87.81.91']
    }
    
    VPN_IPS = ['10.50.50', '10.60.60', '172.20.10']
    
    @staticmethod
    def get_location(pays: str) -> Tuple[float, float]:
        lat, lon = GeoData.COUNTRY_COORDS.get(pays, (48.8566, 2.3522))
        return lat + random.uniform(-1, 1), lon + random.uniform(-1, 1)
    
    @staticmethod
    def generate_ip(pays: str, is_vpn: bool = False) -> str:
        if is_vpn:
            prefix = random.choice(GeoData.VPN_IPS)
        else:
            prefixes = GeoData.IP_RANGES.get(pays, GeoData.IP_RANGES['FR'])
            prefix = random.choice(prefixes)
        return f"{prefix}.{random.randint(1, 254)}"


def weighted_choice(distribution: Dict[str, float]) -> str:
    """Select an item based on weighted distribution"""
    items = list(distribution.keys())
    weights = list(distribution.values())
    return random.choices(items, weights=weights, k=1)[0]


class SimpleEventGenerator:
    """Simplified event generator for streaming"""
    
    def __init__(self):
        self.event_counter = 0
        self.users = self._create_users()
        self.sessions = {}
        
    def _create_users(self) -> List[str]:
        """Create simple user IDs - Event_2 users (11-20)"""
        return [f"UID_{str(i+11).zfill(5)}" for i in range(Config.NUM_USERS)]
    
    def generate_event(self) -> Dict:
        """Generate a single event"""
        self.event_counter += 1
        
        # Select random user
        user_id = random.choice(self.users)
        
        # Select event type
        type_evenement = weighted_choice(Config.EVENT_TYPE_DISTRIBUTION)
        
        # Select device and OS
        type_appareil = weighted_choice(Config.DEVICE_TYPE_DISTRIBUTION)
        os = weighted_choice(Config.OS_DISTRIBUTION[type_appareil])
        
        # Select country and location
        pays = weighted_choice(Config.COUNTRY_DISTRIBUTION)
        latitude, longitude = GeoData.get_location(pays)
        
        # Generate IP
        utilise_vpn = random.random() < 0.1
        adresse_ip = GeoData.generate_ip(pays, utilise_vpn)
        
        # Auth method
        methode_auth = weighted_choice(Config.AUTH_METHOD_DISTRIBUTION)
        
        # Session ID (if applicable)
        id_session = None
        if type_evenement in ['connexion_reussie', 'acces_donnees']:
            id_session = f"SES_{uuid.uuid4().hex[:8].upper()}"
        
        # Device fingerprint
        empreinte = f"{uuid.uuid4().hex[:4].upper()}-{uuid.uuid4().hex[:4].upper()}"
        
        # Create event
        event = AuthEvent(
            id_evenement=f"EV_{str(self.event_counter).zfill(8)}",
            horodatage=datetime.utcnow().isoformat() + 'Z',
            identifiant_utilisateur=user_id,
            adresse_ip=adresse_ip,
            pays=pays,
            type_appareil=type_appareil,
            systeme_exploitation=os,
            type_evenement=type_evenement,
            id_session=id_session,
            latitude=round(latitude, 4),
            longitude=round(longitude, 4),
            latence_requete_ms=random.randint(50, 300),
            methode_authentification=methode_auth,
            age_compte_jours=random.randint(30, 1500),
            utilise_vpn=utilise_vpn,
            empreinte_appareil=empreinte
        )
        
        return asdict(event)


class SSEHandler(BaseHTTPRequestHandler):
    """HTTP Handler for Server-Sent Events"""
    
    generator = SimpleEventGenerator()
    
    def log_message(self, format: str, *args):
        """Override to reduce noise"""
        return
    
    def do_GET(self):
        """Handle GET requests"""
        if self.path == '/':
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            html = """
            <!DOCTYPE html>
            <html>
            <head><title>Event_2 Stream Server</title></head>
            <body>
                <h1>Event_2 SSE Stream Server</h1>
                <p>Endpoints:</p>
                <ul>
                    <li><a href="/events/stream">/events/stream</a> - SSE event stream</li>
                    <li><a href="/health">/health</a> - Health check</li>
                </ul>
            </body>
            </html>
            """
            self.wfile.write(html.encode('utf-8'))
            return
        
        if self.path == '/health':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            health = {
                'status': 'healthy',
                'service': 'event2-stream-server',
                'timestamp': datetime.utcnow().isoformat() + 'Z'
            }
            self.wfile.write(json.dumps(health).encode('utf-8'))
            return
        
        if self.path == '/events/stream':
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.send_header('Cache-Control', 'no-cache')
            self.send_header('Connection', 'keep-alive')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            
            print(f"[{datetime.utcnow().isoformat()}] New client connected to /events/stream")
            
            try:
                while True:
                    # Generate event
                    event = self.generator.generate_event()
                    
                    # Send as SSE
                    sse_data = f"data: {json.dumps(event)}\n\n"
                    self.wfile.write(sse_data.encode('utf-8'))
                    self.wfile.flush()
                    
                    # Sleep based on configured rate
                    time.sleep(1.0 / StreamConfig.EVENTS_PER_SECOND)
                    
            except (BrokenPipeError, ConnectionResetError):
                print(f"[{datetime.utcnow().isoformat()}] Client disconnected")
            except Exception as e:
                print(f"[{datetime.utcnow().isoformat()}] Error: {e}")
            return
        
        # 404 for other paths
        self.send_response(404)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'Not Found')


def run_server(host: str = '0.0.0.0', port: int = 8081):
    """Run the SSE server"""
    server = ThreadingHTTPServer((host, port), SSEHandler)
    
    print(f"\n{'='*70}")
    print(f"  Event_2 SSE Stream Server")
    print(f"{'='*70}")
    print(f"Host: {host}")
    print(f"Port: {port}")
    print(f"Event rate: {StreamConfig.EVENTS_PER_SECOND} events/second")
    print(f"Users: {StreamConfig.NUM_USERS}")
    print(f"\nEndpoints:")
    print(f"  - http://{host if host != '0.0.0.0' else 'localhost'}:{port}/")
    print(f"  - http://{host if host != '0.0.0.0' else 'localhost'}:{port}/events/stream")
    print(f"  - http://{host if host != '0.0.0.0' else 'localhost'}:{port}/health")
    print(f"{'='*70}\n")
    
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\n\nShutting down server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server(host=StreamConfig.HOST, port=StreamConfig.PORT)
