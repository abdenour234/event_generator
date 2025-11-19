# Event_2 Stream Server

Authentication event generator with **Event_2 schema** (French field names and different distributions).

## Features

- **SSE (Server-Sent Events)** HTTP streaming endpoint
- **Event_2 Schema** with French-inspired field names
- **No Kafka** - Pure HTTP streaming for flexibility
- Realistic event generation with anomalies
- Docker-ready

## Quick Start

### Using Docker Compose (Recommended)

```bash
# Build and start the server
docker-compose up --build

# Run in background
docker-compose up -d

# View logs
docker-compose logs -f

# Stop
docker-compose down
```

The server will be available at `http://localhost:8081`

### Using Python Directly

```bash
# Install dependencies (none required for basic streaming)
pip install -r requirements.txt

# Run the server
python stream_server.py
```

## Endpoints

- **`/`** - Server info page
- **`/events/stream`** - SSE event stream (main endpoint)
- **`/health`** - Health check

## Event Schema (Event_2)

Events use French-inspired field names:

```json
{
  "id_evenement": "EV_00000001",
  "horodatage": "2025-11-19T10:30:45.123456Z",
  "identifiant_utilisateur": "UID_00001",
  "adresse_ip": "80.10.20.123",
  "pays": "FR",
  "type_appareil": "smartphone",
  "systeme_exploitation": "Android",
  "type_evenement": "connexion_reussie",
  "id_session": "SES_A1B2C3D4",
  "latitude": 48.8566,
  "longitude": 2.3522,
  "latence_requete_ms": 150,
  "methode_authentification": "motdepasse",
  "age_compte_jours": 365,
  "utilise_vpn": false,
  "empreinte_appareil": "A1B2-C3D4"
}
```

## Event Types

- `connexion_reussie` - Successful login (70%)
- `connexion_echouee` - Failed login (15%)
- `reinitialisation` - Password reset (3%)
- `defi_otp` - OTP challenge (2%)
- `acces_donnees` - Data access (10%)

## Device Types

- `smartphone` - 45% (Android, iOS - no versions)
- `ordinateur` - 40% (Windows, macOS, Linux - no versions)
- `tablette` - 15% (iPadOS, Android - no versions)

## Countries (European Focus)

- FR: 35%, BE: 20%, CH: 15%, DE: 10%, ES: 8%, IT: 5%, NL: 4%, LU: 3%

## Auth Methods

- `motdepasse` - Password (65%)
- `doublfacteur` - Two-factor auth (25%)
- `biometrique` - Biometric (10%)

## Configuration

Environment variables:

- `PORT` - Server port (default: 8081)
- `HOST` - Server host (default: 0.0.0.0)

## Testing the Stream

### Using curl

```bash
# Stream events
curl -N http://localhost:8081/events/stream

# Health check
curl http://localhost:8081/health
```

### Using Python

```python
import requests

url = "http://localhost:8081/events/stream"
with requests.get(url, stream=True) as response:
    for line in response.iter_lines():
        if line:
            decoded = line.decode('utf-8')
            if decoded.startswith('data: '):
                event_json = decoded.replace('data: ', '')
                print(event_json)
```

## Differences from Event_1

| Aspect | Event_1 | Event_2 |
|--------|---------|---------|
| Port | 8080 | 8081 |
| Field Names | English | French-inspired |
| Event ID Prefix | EVT_ | EV_ |
| User ID Prefix | USR_ | UID_ |
| Session ID Prefix | SESS_ | SES_ |
| Device Names | mobile/desktop/tablet | smartphone/ordinateur/tablette |
| OS Versions | Included (e.g., Android 14) | Generic (e.g., Android) |
| Countries | Global mix (US-dominant) | European focus (FR-dominant) |
| Auth Methods | password/mfa/sso | motdepasse/doublfacteur/biometrique |

## Architecture

```
Event_2 Stream Server (Port 8081)
├── HTTP SSE Endpoint
├── Simple Event Generator
└── In-memory State

Separate from:
├── Event_1 (Port 8080)
└── Kafka Infrastructure (managed separately)
```

## Use in Your Project

This generator creates an independent event stream that can be consumed by:

- Kafka producers
- Analytics pipelines
- SIEM systems
- Real-time dashboards
- Testing/development tools

Example consumer:

```python
import requests
import json

def consume_event2_stream():
    url = "http://localhost:8081/events/stream"
    with requests.get(url, stream=True) as response:
        for line in response.iter_lines():
            if line:
                decoded = line.decode('utf-8')
                if decoded.startswith('data: '):
                    event_json = decoded.replace('data: ', '')
                    event = json.loads(event_json)
                    # Process event
                    print(f"Event: {event['id_evenement']} - {event['type_evenement']}")

if __name__ == "__main__":
    consume_event2_stream()
```

## Notes

- Completely independent from Event_1 and Kafka
- Can run simultaneously with Event_1 on different ports
- Lightweight - uses only Python standard library
- Designed for flexibility in downstream integration
