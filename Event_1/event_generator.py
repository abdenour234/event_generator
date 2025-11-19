"""
Realistic SIEM-style Authentication & Session Event Generator - Event_2 Variant
Modified version with reduced users, slower event frequency, and altered schema
"""

import json
import random
import uuid
from datetime import datetime, timedelta
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Tuple
from collections import defaultdict
from math import radians, sin, cos, sqrt, atan2
import time


# ============================================================================
# CONFIGURATION
# ============================================================================

class Config:
    """Global configuration for event generation"""
    
    # User and event settings - REDUCED TO 10 USERS
    NUM_USERS = 10
    EVENTS_PER_SECOND = 5.0  # Legacy average target (kept for backward-compat)
    TICK_INTERVAL = 1.0  # seconds (scheduler tick)

    # Realistic timing model - REDUCED BY 25% (multiplied by 0.75)
    USE_REALISTIC_TIMING = True
    RATE_IDLE = 0.0375        # was 0.05, now 0.0375 (25% reduction)
    RATE_NORMAL = 0.6         # was 0.8, now 0.6 (25% reduction)
    RATE_BURST = 2.25         # was 3.0, now 2.25 (25% reduction)
    
    STATE_MEAN_DURATION_S = {
        'idle': 60,
        'normal': 180,
        'burst': 20
    }
    STATE_WEIGHTS = {
        'idle': 0.25,
        'normal': 0.65,
        'burst': 0.10
    }
    SILENT_PROB = 0.1
    SILENT_MIN_S = 20
    SILENT_MAX_S = 180

    # Global rate scaling - REDUCED BY 25%
    ENABLE_GLOBAL_SCALING = True
    GLOBAL_RATE_SCALING_CHOICES = [0.45, 0.525, 0.6]  # was [0.6, 0.7, 0.8]
    GLOBAL_RATE_SCALING_WEIGHTS = [1, 1, 1]
    GLOBAL_SCALING_EPOCH_S = 300
    
    # Event type distribution - SCHEMA CHANGED (English names, simplified)
    EVENT_TYPE_DISTRIBUTION = {
        'auth_ok': 70,           # was connexion_reussie
        'auth_deny': 15,         # was connexion_echouee
        'pwd_change': 3,         # was reinitialisation
        'mfa_prompt': 2,         # was defi_otp
        'resource_view': 10      # was acces_donnees
    }
    
    # Anomaly settings - SCHEMA CHANGED
    ANOMALY_RATE = 0.05
    ANOMALY_DISTRIBUTION = {
        'geo_anomaly': 30,       # was voyageimpossible
        'vpn_suspicious': 20,    # was connexionvpn
        'brute_force': 20,       # was forcageidentifiants
        'multi_endpoint': 16,    # was multiplesappareils
        'data_leak': 14          # was exfiltration
    }
    
    # Session and security settings
    SESSION_TIMEOUT_MINUTES = 60
    MAX_FAILED_ATTEMPTS_BEFORE_LOCKOUT = 5
    LOCKOUT_DURATION_MINUTES = 30
    IMPOSSIBLE_TRAVEL_SPEED_KMPH = 500
    
    # Device distribution - SIMPLIFIED (no versions)
    DEVICE_TYPE_DISTRIBUTION = {
        'mobile': 45,           # was smartphone
        'desktop': 40,          # was ordinateur
        'tablet': 15            # was tablette
    }
    
    # OS distribution - SIMPLIFIED (no versions)
    OS_DISTRIBUTION = {
        'mobile': {
            'Android': 55,
            'iOS': 45
        },
        'desktop': {
            'Windows': 60,
            'macOS': 25,
            'Linux': 15
        },
        'tablet': {
            'iOS': 55,
            'Android': 45
        }
    }
    
    # Country distribution
    COUNTRY_DISTRIBUTION = {
        'FR': 35,
        'BE': 20,
        'CH': 15,
        'DE': 10,
        'ES': 8,
        'IT': 5,
        'NL': 4,
        'LU': 3
    }
    
    # Auth method distribution - SIMPLIFIED
    AUTH_METHOD_DISTRIBUTION = {
        'password': 65,         # was motdepasse
        'token': 25,            # was doublfacteur
        'biometric': 10         # was biometrique
    }
    
    # Output settings
    OUTPUT_FILE = 'events_generators/Event_2/auth_events_event2_modified.jsonl'
    OUTPUT_TO_FILE = True
    OUTPUT_TO_CONSOLE = False
    BATCH_SIZE = 100


# ============================================================================
# DATA MODELS - SCHEMA CHANGED
# ============================================================================

@dataclass
class GeoLocation:
    """Geographic location data"""
    region: str          # was pays
    lat: float          # was latitude
    lng: float          # was longitude


@dataclass
class UserProfile:
    """User profile with behavioral patterns"""
    uid: str                      # was identifiant_utilisateur
    home_region: str              # was pays_prefere
    trusted_ips: List[str]        # was plages_ip_domicile
    device_prefs: Dict[str, float]  # was preferences_appareil
    active_window: Tuple[int, int]  # was heures_actives_typiques
    tz_offset: int                # was decalage_horaire
    registered_at: datetime       # was compte_cree_le
    account_days: int             # was age_compte_jours
    risk_level: float             # was score_risque
    vpn_rate: float               # was probabilite_vpn
    travel_rate: float            # was probabilite_voyage


@dataclass
class Session:
    """Active user session"""
    sess_id: str                  # was id_session
    uid: str                      # was identifiant_utilisateur
    device_hash: str              # was empreinte_appareil
    device_class: str             # was type_appareil
    source_ip: str                # was adresse_ip
    region: str                   # was pays
    created_ts: datetime          # was debut_session
    last_ts: datetime             # was derniere_activite
    active: bool                  # was est_active


@dataclass
class AuthEvent:
    """Authentication event - NEW SCHEMA"""
    evt_id: str                   # was id_evenement
    ts: str                       # was horodatage
    uid: str                      # was identifiant_utilisateur
    source_ip: str                # was adresse_ip
    region: str                   # was pays
    device_class: str             # was type_appareil
    platform: str                 # was systeme_exploitation
    action: str                   # was type_evenement
    sess_id: Optional[str]        # was id_session
    lat: float                    # kept same
    lng: float                    # was longitude
    delay_ms: int                 # was latence_requete_ms
    auth_type: str                # was methode_authentification
    account_days: int             # was age_compte_jours
    via_vpn: bool                 # was utilise_vpn
    device_hash: str              # was empreinte_appareil


# ============================================================================
# GEO & IP DATA
# ============================================================================

class GeoData:
    """Geographic and IP data provider"""
    
    COUNTRY_COORDS = {
        'FR': (48.8566, 2.3522),
        'BE': (50.8503, 4.3517),
        'CH': (46.9480, 7.4474),
        'DE': (52.5200, 13.4050),
        'ES': (40.4168, -3.7038),
        'IT': (41.9028, 12.4964),
        'NL': (52.3676, 4.9041),
        'LU': (49.6116, 6.1319),
        'GB': (51.5074, -0.1278),
        'US': (37.0902, -95.7129),
        'CA': (45.4215, -75.6972),
        'PT': (38.7223, -9.1393),
        'SE': (59.3293, 18.0686),
        'NO': (59.9139, 10.7522)
    }
    
    IP_RANGES = {
        'FR': ['80.10.20', '80.11.21', '80.12.22'],
        'BE': ['81.20.30', '81.21.31'],
        'CH': ['82.30.40', '82.31.41'],
        'DE': ['83.40.50', '83.41.51'],
        'ES': ['84.50.60', '84.51.61'],
        'IT': ['85.60.70', '85.61.71'],
        'NL': ['86.70.80', '86.71.81'],
        'LU': ['87.80.90', '87.81.91'],
        'GB': ('88.90.100', '88.91.101'),
        'US': ['89.100.110', '89.101.111'],
        'CA': ['90.110.120', '90.111.121'],
        'PT': ['91.120.130', '91.121.131'],
        'SE': ['92.130.140', '92.131.141'],
        'NO': ['93.140.150', '93.141.151']
    }
    
    VPN_IPS = [
        '10.50.50', '10.60.60', '10.70.70',
        '172.20.10', '172.20.20', '172.20.30'
    ]
    
    @staticmethod
    def get_location(region: str) -> GeoLocation:
        """Get geographic coordinates for a country"""
        lat, lng = GeoData.COUNTRY_COORDS.get(region, (0.0, 0.0))
        lat += random.uniform(-1.0, 1.0)
        lng += random.uniform(-1.0, 1.0)
        return GeoLocation(region=region, lat=lat, lng=lng)
    
    @staticmethod
    def generate_ip(region: str, is_vpn: bool = False) -> str:
        """Generate a realistic IP address"""
        if is_vpn:
            prefix = random.choice(GeoData.VPN_IPS)
        else:
            prefixes = GeoData.IP_RANGES.get(region, GeoData.IP_RANGES['FR'])
            prefix = random.choice(prefixes)
        
        return f"{prefix}.{random.randint(1, 254)}"
    
    @staticmethod
    def calculate_distance(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
        """Calculate distance between two points using Haversine formula (in km)"""
        R = 6371
        
        lat1_rad, lng1_rad = radians(lat1), radians(lng1)
        lat2_rad, lng2_rad = radians(lat2), radians(lng2)
        
        dlat = lat2_rad - lat1_rad
        dlng = lng2_rad - lng1_rad
        
        a = sin(dlat/2)**2 + cos(lat1_rad) * cos(lat2_rad) * sin(dlng/2)**2
        c = 2 * atan2(sqrt(a), sqrt(1-a))
        
        return R * c


# ============================================================================
# USER & PROFILE GENERATION
# ============================================================================

class UserGenerator:
    """Generate synthetic user profiles"""
    
    @staticmethod
    def generate_users(num_users: int) -> List[UserProfile]:
        """Generate realistic user profiles"""
        users = []
        
        for i in range(num_users):
            uid = f"U{str(i+1).zfill(4)}"  # Changed format
            
            region = weighted_choice(Config.COUNTRY_DISTRIBUTION)
            trusted_ips = [GeoData.generate_ip(region) for _ in range(random.randint(1, 3))]
            
            device_prefs = {}
            for device, prob in Config.DEVICE_TYPE_DISTRIBUTION.items():
                device_prefs[device] = max(5, prob + random.randint(-10, 10))
            
            total = sum(device_prefs.values())
            device_prefs = {k: v/total for k, v in device_prefs.items()}
            
            if random.random() < 0.8:
                hour_start = random.randint(7, 10)
                hour_end = random.randint(17, 20)
            else:
                hour_start = random.randint(0, 23)
                hour_end = (hour_start + random.randint(6, 12)) % 24
            
            timezone_map = {
                'FR': 1, 'BE': 1, 'CH': 1, 'DE': 1, 'ES': 1,
                'IT': 1, 'NL': 1, 'LU': 1, 'GB': 0, 'US': -5,
                'CA': -5, 'PT': 0, 'SE': 1, 'NO': 1
            }
            tz_offset = timezone_map.get(region, 1)
            
            days_ago = random.randint(1, 1825)
            registered_at = datetime.utcnow() - timedelta(days=days_ago)
            
            risk_level = random.betavariate(2, 8)
            vpn_rate = random.betavariate(1, 9) if random.random() < 0.3 else 0.0
            travel_rate = random.betavariate(1, 20) if random.random() < 0.2 else 0.001
            
            users.append(UserProfile(
                uid=uid,
                home_region=region,
                trusted_ips=trusted_ips,
                device_prefs=device_prefs,
                active_window=(hour_start, hour_end),
                tz_offset=tz_offset,
                registered_at=registered_at,
                account_days=days_ago,
                risk_level=risk_level,
                vpn_rate=vpn_rate,
                travel_rate=travel_rate
            ))
        
        return users


# ============================================================================
# SESSION MANAGER
# ============================================================================

class SessionManager:
    """Manage active user sessions and state"""
    
    def __init__(self):
        self.sessions: Dict[str, Session] = {}
        self.user_sessions: Dict[str, List[str]] = defaultdict(list)
        self.failed_attempts: Dict[str, List[datetime]] = defaultdict(list)
        self.locked_accounts: Dict[str, datetime] = {}
        self.last_location: Dict[str, Tuple[str, datetime, float, float]] = {}
    
    def create_session(self, user: UserProfile, device_class: str, device_hash: str,
                      ip: str, region: str) -> str:
        """Create a new session"""
        sess_id = f"S{uuid.uuid4().hex[:8].upper()}"
        now = datetime.utcnow()
        
        session = Session(
            sess_id=sess_id,
            uid=user.uid,
            device_hash=device_hash,
            device_class=device_class,
            source_ip=ip,
            region=region,
            created_ts=now,
            last_ts=now,
            active=True
        )
        
        self.sessions[sess_id] = session
        self.user_sessions[user.uid].append(sess_id)
        
        return sess_id
    
    def get_active_sessions(self, uid: str) -> List[Session]:
        """Get all active sessions for a user"""
        sessions = []
        now = datetime.utcnow()
        timeout = timedelta(minutes=Config.SESSION_TIMEOUT_MINUTES)
        
        for sess_id in self.user_sessions.get(uid, []):
            session = self.sessions.get(sess_id)
            if session and session.active:
                if now - session.last_ts > timeout:
                    session.active = False
                else:
                    sessions.append(session)
        
        return sessions
    
    def update_session(self, sess_id: str):
        """Update session last_seen timestamp"""
        if sess_id in self.sessions:
            self.sessions[sess_id].last_ts = datetime.utcnow()
    
    def close_session(self, sess_id: str):
        """Close a session"""
        if sess_id in self.sessions:
            self.sessions[sess_id].active = False
    
    def record_failed_attempt(self, uid: str):
        """Record a failed login attempt"""
        now = datetime.utcnow()
        self.failed_attempts[uid].append(now)
        
        cutoff = now - timedelta(hours=1)
        self.failed_attempts[uid] = [
            t for t in self.failed_attempts[uid] if t > cutoff
        ]
        
        recent_failures = len(self.failed_attempts[uid])
        if recent_failures >= Config.MAX_FAILED_ATTEMPTS_BEFORE_LOCKOUT:
            unlock_time = now + timedelta(minutes=Config.LOCKOUT_DURATION_MINUTES)
            self.locked_accounts[uid] = unlock_time
    
    def is_account_locked(self, uid: str) -> bool:
        """Check if account is locked"""
        if uid in self.locked_accounts:
            if datetime.utcnow() < self.locked_accounts[uid]:
                return True
            else:
                del self.locked_accounts[uid]
                return False
        return False
    
    def get_failed_attempts_count(self, uid: str, hours: int = 1) -> int:
        """Get number of failed attempts in the last N hours"""
        cutoff = datetime.utcnow() - timedelta(hours=hours)
        return len([t for t in self.failed_attempts.get(uid, []) if t > cutoff])
    
    def update_location(self, uid: str, region: str, lat: float, lng: float):
        """Update user's last known location"""
        self.last_location[uid] = (region, datetime.utcnow(), lat, lng)
    
    def check_impossible_travel(self, uid: str, new_region: str, 
                               new_lat: float, new_lng: float) -> bool:
        """Check if travel speed is impossible"""
        if uid not in self.last_location:
            return False
        
        old_region, old_time, old_lat, old_lng = self.last_location[uid]
        
        if old_region == new_region:
            return False
        
        distance_km = GeoData.calculate_distance(old_lat, old_lng, new_lat, new_lng)
        time_delta = datetime.utcnow() - old_time
        hours = time_delta.total_seconds() / 3600
        
        if hours == 0:
            return True
        
        speed_kmph = distance_km / hours
        
        return speed_kmph > Config.IMPOSSIBLE_TRAVEL_SPEED_KMPH


# ============================================================================
# EVENT GENERATOR
# ============================================================================

class EventGenerator:
    """Main event generation engine"""
    
    def __init__(self, users: List[UserProfile]):
        self.users = users
        self.user_map = {u.uid: u for u in users}
        self.session_manager = SessionManager()
        self.event_counter = 0
        self.event_buffer = []
        self.rate_controller = RateController()
        
    def generate_device_fingerprint(self, uid: str, device_class: str, platform: str) -> str:
        """Generate a deterministic device fingerprint"""
        seed = f"{uid}_{device_class}_{platform}"
        random.seed(hash(seed))
        fingerprint = f"{uuid.uuid4().hex[:4].upper()}-{uuid.uuid4().hex[:4].upper()}-{uuid.uuid4().hex[:4].upper()}"
        random.seed()
        return fingerprint
    
    def select_device_and_platform(self, user: UserProfile) -> Tuple[str, str]:
        """Select device type and OS for user"""
        device_class = weighted_choice(user.device_prefs)
        platform = weighted_choice(Config.OS_DISTRIBUTION[device_class])
        return device_class, platform
    
    def is_user_active_now(self, user: UserProfile) -> bool:
        """Check if user should be active based on their schedule"""
        now = datetime.utcnow()
        local_hour = (now.hour + user.tz_offset) % 24
        
        start, end = user.active_window
        
        if start < end:
            in_window = start <= local_hour < end
        else:
            in_window = local_hour >= start or local_hour < end
        
        if in_window:
            return random.random() < 0.9
        else:
            return random.random() < 0.1
    
    def get_activity_multiplier(self) -> float:
        """Get activity multiplier based on time of day (UTC)"""
        hour = datetime.utcnow().hour
        
        if 8 <= hour < 18:
            return 1.5
        elif 6 <= hour < 8 or 18 <= hour < 22:
            return 1.0
        else:
            return 0.3
    
    def should_inject_anomaly(self) -> Optional[str]:
        """Decide if this event should be anomalous"""
        if random.random() < Config.ANOMALY_RATE:
            return weighted_choice(Config.ANOMALY_DISTRIBUTION)
        return None
    
    def generate_normal_event(self, user: UserProfile) -> Optional[AuthEvent]:
        """Generate a normal (non-anomalous) event"""
        if self.session_manager.is_account_locked(user.uid):
            if random.random() < 0.5:
                return self.create_password_reset_event(user)
            return None
        
        active_sessions = self.session_manager.get_active_sessions(user.uid)
        
        action = weighted_choice(Config.EVENT_TYPE_DISTRIBUTION)
        
        if active_sessions and random.random() < 0.7:
            action = 'resource_view'
        
        if action == 'auth_ok':
            if active_sessions:
                if random.random() < 0.05:
                    return self.create_login_success_event(user, force_new_device=True)
                return None
            return self.create_login_success_event(user)
        
        elif action == 'auth_deny':
            return self.create_login_fail_event(user)
        
        elif action == 'pwd_change':
            return self.create_password_reset_event(user)
        
        elif action == 'mfa_prompt':
            return self.create_mfa_prompt_event(user)
        
        elif action == 'resource_view':
            if active_sessions:
                return self.create_data_access_event(user, random.choice(active_sessions))
            return None
        
        return None
    
    def create_login_success_event(self, user: UserProfile, 
                                   force_new_device: bool = False,
                                   override_region: str = None,
                                   override_ip: str = None,
                                   override_vpn: bool = False) -> AuthEvent:
        """Create a login success event"""
        device_class, platform = self.select_device_and_platform(user)
        device_hash = self.generate_device_fingerprint(user.uid, device_class, platform)
        
        via_vpn = override_vpn or (random.random() < user.vpn_rate)
        region = override_region or user.home_region
        ip = override_ip or GeoData.generate_ip(region, via_vpn)
        location = GeoData.get_location(region)
        
        sess_id = self.session_manager.create_session(
            user, device_class, device_hash, ip, region
        )
        
        self.session_manager.update_location(user.uid, region, location.lat, location.lng)
        
        auth_type = weighted_choice(Config.AUTH_METHOD_DISTRIBUTION)
        delay = random.randint(50, 300)
        
        return self.create_event(
            user=user,
            action='auth_ok',
            sess_id=sess_id,
            device_class=device_class,
            platform=platform,
            device_hash=device_hash,
            ip=ip,
            region=region,
            lat=location.lat,
            lng=location.lng,
            via_vpn=via_vpn,
            auth_type=auth_type,
            delay=delay
        )
    
    def create_login_fail_event(self, user: UserProfile,
                               override_ip: str = None) -> AuthEvent:
        """Create a login failure event"""
        device_class, platform = self.select_device_and_platform(user)
        device_hash = self.generate_device_fingerprint(user.uid, device_class, platform)
        
        region = user.home_region
        ip = override_ip or GeoData.generate_ip(region)
        location = GeoData.get_location(region)
        
        self.session_manager.record_failed_attempt(user.uid)
        
        auth_type = weighted_choice(Config.AUTH_METHOD_DISTRIBUTION)
        delay = random.randint(50, 200)
        
        return self.create_event(
            user=user,
            action='auth_deny',
            sess_id=None,
            device_class=device_class,
            platform=platform,
            device_hash=device_hash,
            ip=ip,
            region=region,
            lat=location.lat,
            lng=location.lng,
            via_vpn=False,
            auth_type=auth_type,
            delay=delay
        )
    
    def create_password_reset_event(self, user: UserProfile) -> AuthEvent:
        """Create a password reset event"""
        device_class, platform = self.select_device_and_platform(user)
        device_hash = self.generate_device_fingerprint(user.uid, device_class, platform)
        
        region = user.home_region
        ip = GeoData.generate_ip(region)
        location = GeoData.get_location(region)
        
        return self.create_event(
            user=user,
            action='pwd_change',
            sess_id=None,
            device_class=device_class,
            platform=platform,
            device_hash=device_hash,
            ip=ip,
            region=region,
            lat=location.lat,
            lng=location.lng,
            via_vpn=False,
            auth_type='password',
            delay=random.randint(100, 400)
        )
    
    def create_mfa_prompt_event(self, user: UserProfile) -> AuthEvent:
        """Create an MFA challenge event"""
        device_class, platform = self.select_device_and_platform(user)
        device_hash = self.generate_device_fingerprint(user.uid, device_class, platform)
        
        region = user.home_region
        ip = GeoData.generate_ip(region)
        location = GeoData.get_location(region)
        
        return self.create_event(
            user=user,
            action='mfa_prompt',
            sess_id=None,
            device_class=device_class,
            platform=platform,
            device_hash=device_hash,
            ip=ip,
            region=region,
            lat=location.lat,
            lng=location.lng,
            via_vpn=False,
            auth_type='token',
            delay=random.randint(80, 250)
        )
    
    def create_data_access_event(self, user: UserProfile, session: Session) -> AuthEvent:
        """Create a data access event using existing session"""
        location = GeoData.get_location(session.region)
        
        self.session_manager.update_session(session.sess_id)
        
        return self.create_event(
            user=user,
            action='resource_view',
            sess_id=session.sess_id,
            device_class=session.device_class,
            platform='Unknown',
            device_hash=session.device_hash,
            ip=session.source_ip,
            region=session.region,
            lat=location.lat,
            lng=location.lng,
            via_vpn=session.source_ip.startswith('10.') or session.source_ip.startswith('172.20.'),
            auth_type='session',
            delay=random.randint(30, 150)
        )
    
    def create_event(self, user: UserProfile, action: str, sess_id: Optional[str],
                    device_class: str, platform: str, device_hash: str,
                    ip: str, region: str, lat: float, lng: float,
                    via_vpn: bool, auth_type: str, delay: int) -> AuthEvent:
        """Create an event object"""
        self.event_counter += 1
        
        return AuthEvent(
            evt_id=f"E{str(self.event_counter).zfill(8)}",
            ts=datetime.utcnow().isoformat() + 'Z',
            uid=user.uid,
            source_ip=ip,
            region=region,
            device_class=device_class,
            platform=platform,
            action=action,
            sess_id=sess_id,
            lat=round(lat, 4),
            lng=round(lng, 4),
            delay_ms=delay,
            auth_type=auth_type,
            account_days=user.account_days,
            via_vpn=via_vpn,
            device_hash=device_hash
        )
    
    # ========================================================================
    # ANOMALY INJECTION
    # ========================================================================
    
    def inject_impossibletravel_anomaly(self, user: UserProfile) -> Optional[AuthEvent]:
        """Inject impossible travel anomaly"""
        if user.uid not in self.session_manager.last_location:
            return None
        
        old_region, old_time, old_lat, old_lng = self.session_manager.last_location[user.uid]
        
        far_regions = [c for c in Config.COUNTRY_DISTRIBUTION.keys() if c != old_region]
        new_region = random.choice(far_regions)
        
        location = GeoData.get_location(new_region)
        if not self.session_manager.check_impossible_travel(user.uid, new_region, 
                                                            location.lat, location.lng):
            return None
        
        ip = GeoData.generate_ip(new_region)
        
        return self.create_login_success_event(
            user,
            force_new_device=True,
            override_region=new_region,
            override_ip=ip
        )
    
    def inject_vpnlogin_anomaly(self, user: UserProfile) -> Optional[AuthEvent]:
        """Inject suspicious VPN login"""
        if user.vpn_rate > 0.3:
            return None
        
        return self.create_login_success_event(
            user,
            override_vpn=True
        )
    
    def inject_credentialstuffing_anomaly(self, user: UserProfile) -> List[AuthEvent]:
        """Inject credential stuffing attack (burst of failures from multiple IPs)"""
        events = []
        
        num_attempts = random.randint(5, 15)
        
        for _ in range(num_attempts):
            random_region = random.choice(list(Config.COUNTRY_DISTRIBUTION.keys()))
            random_ip = GeoData.generate_ip(random_region)
            
            event = self.create_login_fail_event(user, override_ip=random_ip)
            events.append(event)
        
        if len(events) >= Config.MAX_FAILED_ATTEMPTS_BEFORE_LOCKOUT:
            events.append(self.create_password_reset_event(user))
        
        return events
    
    def inject_multipledevicelogin_anomaly(self, user: UserProfile) -> List[AuthEvent]:
        """Inject multiple simultaneous device logins"""
        events = []
        
        num_devices = random.randint(2, 3)
        
        for _ in range(num_devices):
            event = self.create_login_success_event(user, force_new_device=True)
            events.append(event)
            time.sleep(0.01)
        
        return events
    
    def inject_dataexfiltration_anomaly(self, user: UserProfile) -> List[AuthEvent]:
        """Inject data exfiltration pattern"""
        events = []
        
        login_event = self.create_login_success_event(user, override_vpn=True)
        events.append(login_event)
        
        active_sessions = self.session_manager.get_active_sessions(user.uid)
        if not active_sessions:
            return events
        
        session = active_sessions[-1]
        
        num_access = random.randint(10, 25)
        for _ in range(num_access):
            location = GeoData.get_location(session.region)
            event = self.create_event(
                user=user,
                action='resource_view',
                sess_id=session.sess_id,
                device_class=session.device_class,
                platform='Unknown',
                device_hash=session.device_hash,
                ip=session.source_ip,
                region=session.region,
                lat=location.lat,
                lng=location.lng,
                via_vpn=True,
                auth_type='session',
                delay=random.randint(400, 1200)
            )
            events.append(event)
        
        return events
    
    def generate_event_with_anomalies(self, user: UserProfile) -> List[AuthEvent]:
        """Generate event(s), potentially with anomalies"""
        anomaly_type = self.should_inject_anomaly()
        
        if anomaly_type:
            if anomaly_type == 'geo_anomaly':
                event = self.inject_impossibletravel_anomaly(user)
                return [event] if event else []
            
            elif anomaly_type == 'vpn_suspicious':
                event = self.inject_vpnlogin_anomaly(user)
                return [event] if event else []
            
            elif anomaly_type == 'brute_force':
                return self.inject_credentialstuffing_anomaly(user)
            
            elif anomaly_type == 'multi_endpoint':
                return self.inject_multipledevicelogin_anomaly(user)
            
            elif anomaly_type == 'data_leak':
                return self.inject_dataexfiltration_anomaly(user)
        
        event = self.generate_normal_event(user)
        return [event] if event else []
    
    def emit_event(self, event: AuthEvent):
        """Emit an event (write to file/console)"""
        event_dict = asdict(event)
        
        self.event_buffer.append(event_dict)
        
        if Config.OUTPUT_TO_CONSOLE:
            print(json.dumps(event_dict, indent=2))
        
        if Config.OUTPUT_TO_FILE and len(self.event_buffer) >= Config.BATCH_SIZE:
            self.flush_events()
    
    def flush_events(self):
        """Flush buffered events to file"""
        if not self.event_buffer:
            return
        
        with open(Config.OUTPUT_FILE, 'a', encoding='utf-8') as f:
            for event in self.event_buffer:
                f.write(json.dumps(event) + '\n')
        
        print(f"✓ Wrote {len(self.event_buffer)} events to {Config.OUTPUT_FILE}")
        self.event_buffer.clear()
    
    def run(self, duration_seconds: int = 60):
        """Run the event generator for specified duration"""
        print(f"\n{'='*70}")
        print(f"  SIEM Event Generator Event_2 Modified Started")
        print(f"{'='*70}")
        print(f"Users: {len(self.users)} (REDUCED)")
        if Config.USE_REALISTIC_TIMING:
            print("Timing: realistic (idle/normal/burst + silent gaps)")
            print(f"Rates: idle={Config.RATE_IDLE}/s, normal={Config.RATE_NORMAL}/s, burst={Config.RATE_BURST}/s")
            print("(All rates REDUCED by 25%)")
            if Config.ENABLE_GLOBAL_SCALING:
                print(f"Global scaling: random in {Config.GLOBAL_RATE_SCALING_CHOICES} every ~{Config.GLOBAL_SCALING_EPOCH_S}s")
        else:
            print(f"Target rate: {Config.EVENTS_PER_SECOND} events/second")
        print(f"Duration: {duration_seconds} seconds")
        print(f"Anomaly rate: {Config.ANOMALY_RATE * 100}%")
        print(f"Output file: {Config.OUTPUT_FILE}")
        print(f"{'='*70}\n")
        
        start_time = time.time()
        end_time = start_time + duration_seconds
        
        if Config.OUTPUT_TO_FILE:
            with open(Config.OUTPUT_FILE, 'w', encoding='utf-8') as f:
                pass
        
        tick_count = 0
        total_events = 0
        
        now = time.time()
        next_event_ts = now + self.rate_controller.sample_interarrival(self.get_activity_multiplier())

        while time.time() < end_time:
            tick_start = time.time()
            tick_count += 1
            
            self.rate_controller.rollover_states()

            now = time.time()
            while now >= next_event_ts and now < end_time:
                active_users = [u for u in self.users if self.is_user_active_now(u)]
                if not active_users:
                    active_users = random.sample(self.users, min(5, len(self.users)))

                user = random.choice(active_users)

                events = self.generate_event_with_anomalies(user)

                for event in events:
                    self.emit_event(event)
                    total_events += 1

                next_event_ts = now + self.rate_controller.sample_interarrival(self.get_activity_multiplier())
                now = time.time()
            
            if tick_count % 10 == 0:
                elapsed = time.time() - start_time
                rate = total_events / elapsed if elapsed > 0 else 0
                print(f"[{tick_count}s] Generated {total_events} events ({rate:.1f} events/sec)")
            
            tick_elapsed = time.time() - tick_start
            sleep_time = max(0, Config.TICK_INTERVAL - tick_elapsed)
            time.sleep(sleep_time)
        
        self.flush_events()
        
        total_time = time.time() - start_time
        print(f"\n{'='*70}")
        print(f"  Generation Complete")
        print(f"{'='*70}")
        print(f"Total events: {total_events}")
        print(f"Total time: {total_time:.1f} seconds")
        print(f"Average rate: {total_events / total_time:.1f} events/second")
        print(f"Output file: {Config.OUTPUT_FILE}")
        print(f"{'='*70}\n")


# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def weighted_choice(distribution: Dict[str, float]) -> str:
    """Select an item based on weighted distribution"""
    items = list(distribution.keys())
    weights = list(distribution.values())
    return random.choices(items, weights=weights, k=1)[0]


def poisson(lambda_val: float) -> int:
    """Generate a Poisson-distributed random number"""
    L = 2.71828 ** (-lambda_val)
    k = 0
    p = 1.0
    
    while p > L:
        k += 1
        p *= random.random()
    
    return k - 1


# ============================================================================
# RATE CONTROLLER (Realistic timing)
# ============================================================================

class RateController:
    """Markov-modulated Poisson process with idle/normal/burst and silent gaps."""

    def __init__(self):
        self.state: str = 'normal'
        self.state_end_ts: float = time.time() + self._sample_state_duration('normal')
        self.scaling: float = self._choose_scaling()
        self.scaling_end_ts: float = time.time() + self._sample_scaling_duration()

    def _state_rate(self, state: str) -> float:
        if state == 'idle':
            return Config.RATE_IDLE
        if state == 'burst':
            return Config.RATE_BURST
        if state == 'silent':
            return 0.0
        return Config.RATE_NORMAL

    def _sample_state_duration(self, state: str) -> float:
        if state == 'silent':
            return random.uniform(Config.SILENT_MIN_S, Config.SILENT_MAX_S)
        mean = Config.STATE_MEAN_DURATION_S.get(state, 60)
        return max(5.0, random.expovariate(1.0 / mean))

    def _choose_scaling(self) -> float:
        if not Config.ENABLE_GLOBAL_SCALING:
            return 1.0
        choices = Config.GLOBAL_RATE_SCALING_CHOICES
        weights = Config.GLOBAL_RATE_SCALING_WEIGHTS
        return random.choices(choices, weights=weights, k=1)[0]

    def _sample_scaling_duration(self) -> float:
        if not Config.ENABLE_GLOBAL_SCALING:
            return 10_000_000.0
        base = Config.GLOBAL_SCALING_EPOCH_S
        jitter = base * random.uniform(-0.2, 0.2)
        return max(30.0, base + jitter)

    def _choose_next_state(self) -> str:
        if random.random() < Config.SILENT_PROB:
            return 'silent'
        keys = list(Config.STATE_WEIGHTS.keys())
        weights = list(Config.STATE_WEIGHTS.values())
        return random.choices(keys, weights=weights, k=1)[0]

    def rollover_states(self):
        now = time.time()
        if now >= self.state_end_ts:
            self.state = self._choose_next_state()
            self.state_end_ts = now + self._sample_state_duration(self.state)
        if now >= self.scaling_end_ts:
            self.scaling = self._choose_scaling()
            self.scaling_end_ts = now + self._sample_scaling_duration()

    def sample_interarrival(self, activity_multiplier: float = 1.0) -> float:
        """Sample inter-arrival seconds for the current state."""
        now = time.time()
        if self.state == 'silent':
            return max(0.01, self.state_end_ts - now)

        base_rate = self._state_rate(self.state)
        lam = max(0.0001, base_rate * max(0.05, activity_multiplier) * max(0.05, self.scaling))
        return random.expovariate(lam)


# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

def main():
    """Main entry point"""
    print("Initializing SIEM Event Generator Event_2 Modified...")
    
    print(f"Generating {Config.NUM_USERS} user profiles...")
    users = UserGenerator.generate_users(Config.NUM_USERS)
    print(f"✓ Created {len(users)} users")
    
    generator = EventGenerator(users)
    
    duration = 300
    
    try:
        generator.run(duration_seconds=duration)
    except KeyboardInterrupt:
        print("\n\n⚠ Generation interrupted by user")
        generator.flush_events()
        print("Events saved successfully")


if __name__ == "__main__":
    main()