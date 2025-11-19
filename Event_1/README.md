# SIEM Event Generator - Docker

Production-ready SIEM authentication event generator with HTTP streaming API.

## 🚀 Quick Start

### Using Docker Compose (Recommended)

```powershell
# Build and start the container
docker-compose up -d

# View logs
docker-compose logs -f

# Stop the container
docker-compose down
```

### Using Docker CLI

```powershell
# Build the image
docker build -t siem-event-generator .

# Run the container
docker run -d -p 8080:8080 --name siem-events siem-event-generator

# View logs
docker logs -f siem-events

# Stop the container
docker stop siem-events
docker rm siem-events
```

## 📡 API Endpoints

Once running, the server exposes these endpoints on **port 8080**:

### Get API Info
```powershell
curl http://localhost:8080/
```

### Real-time Event Stream (Server-Sent Events)
```powershell
curl http://localhost:8080/events/stream
```

### Batch of Events (JSON Array)
```powershell
curl http://localhost:8080/events/batch
```

### Single Event
```powershell
curl http://localhost:8080/events/single
```

### Statistics
```powershell
curl http://localhost:8080/stats
```

### Health Check
```powershell
curl http://localhost:8080/health
```

## 📊 Example Usage

### PowerShell - Get batch of events
```powershell
$response = Invoke-RestMethod -Uri http://localhost:8080/events/batch
$response.events | ConvertTo-Json
```

### PowerShell - Monitor statistics
```powershell
while ($true) {
    $stats = Invoke-RestMethod -Uri http://localhost:8080/stats
    Write-Host "Events: $($stats.total_events) | Rate: $($stats.events_per_second)/s"
    Start-Sleep -Seconds 5
}
```

### PowerShell - Stream events in real-time
```powershell
Invoke-WebRequest -Uri http://localhost:8080/events/stream -UseBasicParsing -TimeoutSec 0 | 
    ForEach-Object { $_.Content }
```

### Python - Consume event stream
```python
import requests
import json

response = requests.get('http://localhost:8080/events/stream', stream=True)

for line in response.iter_lines():
    if line.startswith(b'data: '):
        data = line.decode('utf-8')[6:]
        event = json.loads(data)
        print(f"Event: {event['event_type']} - User: {event['user_id']}")
```

## ⚙️ Configuration

Edit `event_generator.py` to customize:

```python
class Config:
  NUM_USERS = 30                    # Number of users
  ANOMALY_RATE = 0.05               # 5% anomalous events

  # Realistic timing model (bursty + idle + silent gaps)
  USE_REALISTIC_TIMING = True
  RATE_IDLE = 0.05                  # ~1 event every 20s
  RATE_NORMAL = 0.8                 # ~4 events in 5s
  RATE_BURST = 3.0                  # short bursts up to 3/s
  STATE_MEAN_DURATION_S = {
    'idle': 60,
    'normal': 180,
    'burst': 20
  }
  STATE_WEIGHTS = {'idle': 0.25, 'normal': 0.65, 'burst': 0.10}
  SILENT_PROB = 0.06                # chance to insert a long silence
  SILENT_MIN_S = 20                 # at least 20s without events
  SILENT_MAX_S = 180                # up to 3 minutes without events

  # Global rate scaling (reduces overall frequency randomly)
  ENABLE_GLOBAL_SCALING = True
  GLOBAL_RATE_SCALING_CHOICES = [0.2, 0.3, 0.4]   # 20%, 30%, 40%
  GLOBAL_RATE_SCALING_WEIGHTS = [1, 1, 1]         # equal probabilities
  GLOBAL_SCALING_EPOCH_S = 300                    # re-sample every ~5 minutes
```
  # Legacy setting (used only if USE_REALISTIC_TIMING=False)
  EVENTS_PER_SECOND = 5.0

Rebuild the container after changes:
```powershell
docker-compose up -d --build
```

## 📋 Event Format

Each event follows this JSON schema:

```json
{
  "event_id": "EVT_00000123",
  "timestamp": "2025-11-06T14:32:15Z",
  "user_id": "USR_00042",
  "ip_address": "198.51.100.22",
  "country": "FR",
  "device_type": "mobile",
  "os": "Android 14",
  "event_type": "login_success",
  "session_id": "SESS_A7B3C1D2",
  "lat": 48.8566,
  "lon": 2.3522,
  "request_latency_ms": 120,
  "auth_method": "password",
  "account_age_days": 453,
  "is_vpn": false,
  "device_fingerprint": "A7G1-91C9-B55D"
}
```

## 🎯 Event Types

- `login_success` (70%)
- `login_fail` (15%)
- `data_access` (10%)
- `password_reset` (3%)
- `otp_challenge` (2%)

## ⚠️ Anomaly Types (5% of events)

- **Impossible Travel** - Logins from distant countries in short timeframes
- **VPN Login** - Unexpected VPN usage
- **Credential Stuffing** - Burst of failures from multiple IPs
- **Multiple Device Login** - Simultaneous logins from different devices
- **Data Exfiltration** - High-volume data access via VPN

## 🔍 Monitoring

### View container logs
```powershell
docker-compose logs -f
```

### Check container health
```powershell
docker ps
# Look for "healthy" status
```

### View stats in browser
Open: http://localhost:8080/stats

## ⏱️ Realistic Timing Model

The generator now uses a Markov-modulated Poisson process (optional) to create
more realistic traffic patterns:

- Idle, normal, and burst states with different rates
- Occasional long silent gaps (0 events for tens of seconds to minutes)
- Daily activity multiplier (time-of-day) still applies
- Optional global rate scaling that randomly reduces overall frequency to
  20/30/40% for several minutes at a time (set by `GLOBAL_SCALING_EPOCH_S`).

Toggle with `Config.USE_REALISTIC_TIMING`. Tune `RATE_*`, `STATE_*`, and
`SILENT_*` to match your scenario. When enabled, you will observe periods like:

- 1 event in 10 seconds
- Short bursts of ~3 events/sec
- 30–120 seconds with no events at all

## 🛑 Troubleshooting

### Port already in use
```powershell
# Change port in docker-compose.yml
ports:
  - "9090:8080"  # Use port 9090 instead
```

### Container won't start
```powershell
# Check logs
docker-compose logs

# Rebuild from scratch
docker-compose down
docker-compose build --no-cache
docker-compose up -d
```

## 📦 Files

- `Dockerfile` - Container definition
- `docker-compose.yml` - Docker Compose configuration
- `event_generator.py` - Core event generator logic
- `event_server.py` - HTTP API server
- `requirements.txt` - Python dependencies

## 🌐 Integration Examples

### Send to SIEM (Splunk, ELK, etc.)

Configure your SIEM to consume from:
- **HTTP Event Collector**: Point to `http://localhost:8080/events/stream`
- **Polling**: Use `http://localhost:8080/events/batch` with scheduled requests

### Forward to Kafka

Use a sidecar container to forward events from the stream to Kafka topics.

### Store to Database

Create a consumer that reads from `/events/stream` and writes to your database.

---

**🎉 Your SIEM event generator is now running on port 8080!**
