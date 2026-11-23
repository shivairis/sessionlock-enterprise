/** SessionLock JavaScript/TypeScript SDK */

export interface RiskScoreComponents {
  combined_score: number;
  heuristic_score: number;
  behavioral_score: number;
  threat_score: number;
  biometric_score: number;
  confidence: number;
  threshold: number;
  exceeds_threshold: boolean;
  anomalies: Array<Record<string, any>>;
  threat_details?: Record<string, any>;
  biometric_details?: Record<string, any>;
  profile_stats: Record<string, any>;
}

export interface RiskAssessment {
  action: 'allow' | 'step_up' | 'revoke' | 'alert';
  risk_score: RiskScoreComponents;
  reason: string;
  requires_totp: boolean;
  session_id: string;
}

export interface SessionContext {
  session_id: string;
  user_id: string;
  tenant_id: string;
  created_at: number;
  last_activity: number;
  ip: string;
  asn: string;
  country: string;
  user_agent: string;
  ua_fingerprint: string;
  tls_channel: string;
  tls_fingerprint: string;
  sensitivity: string;
  action: string;
  decisions: Array<Record<string, any>>;
  risk_scores: Array<Record<string, any>>;
  biometric_features: Record<string, any>;
  verified_signals: Record<string, number>;
  step_up_count: number;
  revoked: boolean;
}

export interface BiometricData {
  keystrokes: Array<{
    dwell_time: number;
    flight_time: number;
    timestamp: number;
  }>;
  mouse: Array<{
    x: number;
    y: number;
    velocity: number;
    acceleration: number;
    timestamp: number;
  }>;
  touch: Array<{
    pressure: number;
    duration: number;
    swipe_velocity: number;
    timestamp: number;
  }>;
}

export interface ThreatIntelResult {
  ip: string;
  risk_score: number;
  confidence: number;
  categories: string[];
  sources: string[];
  is_mock: boolean;
}

export interface AnalyticsSummary {
  total_sessions: number;
  active_sessions: number;
  step_ups_24h: number;
  revokes_24h: number;
  threat_hits_24h: number;
  biometric_anomalies_24h: number;
  avg_risk_score: number;
  top_attack_types: Record<string, number>;
}

export class SessionLockClient {
  private baseUrl: string;
  private apiKey?: string;
  private axios: any;

  constructor(baseUrl: string = 'http://localhost:8000', apiKey?: string) {
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.apiKey = apiKey;
    // Dynamic import for axios to avoid bundling issues
  }

  private async getAxios() {
    if (!this.axios) {
      const axios = (await import('axios')).default;
      this.axios = axios.create({
        baseURL: this.baseUrl,
        timeout: 30000,
        headers: this.apiKey ? { Authorization: `Bearer ${this.apiKey}` } : {},
      });
    }
    return this.axios;
  }

  async assessRisk(
    userId: string,
    sessionId: string,
    context: Record<string, any>,
    biometrics?: BiometricData,
    tenantId: string = 'default'
  ): Promise<RiskAssessment> {
    const axios = await this.getAxios();
    const payload = { user_id: userId, tenant_id: tenantId, session_id: sessionId, ...context };
    if (biometrics) payload.biometrics = biometrics;
    const response = await axios.post('/api/v1/risk/assess', payload);
    return response.data;
  }

  async verifyStepUp(
    sessionId: string,
    userId: string,
    totpCode: string,
    tenantId: string = 'default'
  ): Promise<Record<string, any>> {
    const axios = await this.getAxios();
    const response = await axios.post(`/api/v1/sessions/${sessionId}/verify`, {
      user_id: userId,
      tenant_id: tenantId,
      totp_code: totpCode,
    });
    return response.data;
  }

  async getSession(sessionId: string, tenantId: string = 'default'): Promise<SessionContext> {
    const axios = await this.getAxios();
    const response = await axios.get(`/api/v1/sessions/${sessionId}`);
    return response.data;
  }

  async collectBiometrics(
    userId: string,
    sessionId: string,
    biometrics: BiometricData,
    tenantId: string = 'default'
  ): Promise<Record<string, any>> {
    const axios = await this.getAxios();
    const payload = { user_id: userId, tenant_id: tenantId, session_id: sessionId, ...biometrics };
    const response = await axios.post('/api/v1/biometrics/collect', payload);
    return response.data;
  }

  async checkThreat(ip: string, tenantId: string = 'default'): Promise<ThreatIntelResult> {
    const axios = await this.getAxios();
    const response = await axios.post('/api/v1/threat/check', { ip, tenant_id: tenantId });
    return response.data;
  }

  async getAnalytics(tenantId: string = 'default'): Promise<AnalyticsSummary> {
    const axios = await this.getAxios();
    const response = await axios.get('/api/v1/analytics/summary');
    return response.data;
  }
}