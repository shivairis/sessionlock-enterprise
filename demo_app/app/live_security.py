"""Measured session ML and cached public vulnerability intelligence."""
import asyncio,time
from datetime import datetime,timedelta
import numpy as np
import httpx
from app.models import BiometricProfile, BiometricData, RequestObservation
from app.intelligence import Signals, analyze

class FeedCache:
    def __init__(self):
        self.data=None;self.refreshed=0;self.retry_after=0;self.lock=asyncio.Lock()
    async def get(self):
        if time.time()<self.retry_after or (self.data and time.time()-self.refreshed<900):return self.status()
        async with self.lock:
            if time.time()<self.retry_after or (self.data and time.time()-self.refreshed<900):return self.status()
            for url in ['https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json','https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json']:
                try:
                    async with httpx.AsyncClient(timeout=8,follow_redirects=True) as client:
                        response=await client.get(url);response.raise_for_status();data=response.json()
                    items=sorted(data['vulnerabilities'],key=lambda row:(row['dateAdded'],row['cveID']),reverse=True)[:15]
                    self.data={'source':'CISA Known Exploited Vulnerabilities','source_url':url,'catalog_version':data.get('catalogVersion'),'published_at':data.get('dateReleased'),'items':[{k:row.get(k,'') for k in ['cveID','vendorProject','product','vulnerabilityName','dateAdded','dueDate','requiredAction','knownRansomwareCampaignUse']} for row in items]}
                    self.refreshed=time.time();self.retry_after=0;return self.status()
                except (httpx.HTTPError,ValueError,KeyError,TypeError):continue
            self.retry_after=time.time()+60
            return self.status(failed=True)
    def status(self,failed=False):
        stale=bool(self.data and time.time()-self.refreshed>=900)
        return {**(self.data or {'items':[],'source':'CISA Known Exploited Vulnerabilities'}),'status':'stale' if stale else 'live' if self.data else 'unavailable','fetched_at':datetime.utcfromtimestamp(self.refreshed).isoformat()+'Z' if self.refreshed else None,'error':'Source unavailable; showing cached records only.' if stale else 'Public feed unavailable; no simulated records substituted.' if not self.data else None,'kind':'public_vulnerability_advisories','cache_seconds':900}
feed_cache=FeedCache()

def summarize_features(body):
    k=body.get('keystroke_features') or {};m=body.get('mouse_features') or {}
    arrays=[k.get('dwell_times',[]),k.get('flight_times',[]),m.get('velocities',[]),k.get('digraph_times',[])]
    cleaned=[]
    for values in arrays:
        if not isinstance(values,list) or len(values)>500:raise ValueError('Feature arrays must contain at most 500 samples')
        if any(not isinstance(v,(int,float)) or not np.isfinite(v) or v<0 or v>100000 for v in values):raise ValueError('Invalid biometric samples')
        cleaned.append(values)
    return {'means':[float(np.mean(v)) if v else 0 for v in cleaned],'stds':[max(float(np.std(v)),10) if v else 10 for v in cleaned],'counts':[len(v) for v in cleaned]}

def profile_deviation(profile,body):
    current=summarize_features(body);base=profile.baseline
    # Older baselines stored three channels; compare only the channels both sides share.
    pairs=[(mean,base['means'][i],base['stds'][i],current['counts'][i],base['counts'][i])
           for i,mean in enumerate(current['means']) if i<len(base['means'])]
    scores=[min(abs(mean-centre)/max(scale,10)/5,1)
            for mean,centre,scale,now_count,base_count in pairs
            if now_count>=3 and base_count>=3]
    return float(np.mean(scores)) if scores else None

def session_ml(db,user,session,request):
    profile=db.query(BiometricProfile).filter(BiometricProfile.user_id==user.id,BiometricProfile.enabled==True).first()
    bio=db.query(BiometricData).filter(BiometricData.session_id==session.id,
        BiometricData.collected_at>=datetime.utcnow()-timedelta(minutes=5)).order_by(BiometricData.collected_at.desc()).first() if profile else None
    deviation=profile_deviation(profile,{'keystroke_features':bio.keystroke_features,'mouse_features':bio.mouse_features}) if profile and bio else None
    rate=db.query(RequestObservation).filter(RequestObservation.session_id==session.id,RequestObservation.recorded_at>=datetime.utcnow()-timedelta(minutes=1)).count()
    user_agent_changed = request.headers.get('user-agent', '') != session.user_agent
    from app.models import AuditLog
    from app.session_signals import activity_window

    window = activity_window(user.tenant)
    failures = db.query(AuditLog).filter(
        AuditLog.tenant_id == user.tenant_id, AuditLog.user_id == user.id,
        AuditLog.action.in_(("authentication_failed", "session_recovery_failed", "step_up_failed")),
        AuditLog.created_at >= datetime.utcnow() - timedelta(minutes=5),
    ).count()
    signals=Signals(new_network=int(request.client.host!=session.ip_address),new_device=int(user_agent_changed),requests_per_minute=rate,biometric_deviation=deviation or 0,failed_auth_attempts=min(failures,1000),unusual_hour=int(window["outside"]))
    from app.network_context import compare
    from app.policy import active_policy
    result=analyze(signals, active_policy(user.tenant).get("risk_model", "3.1.0"))
    result["network_context"] = {**compare(session.ip_address, request.client.host),
                                 "baseline_ip": session.ip_address, "observed_ip": request.client.host}
    result["browser_context"] = {"baseline": session.user_agent[:240],
                                 "observed": request.headers.get("user-agent", "")[:240]}
    result["user_agent_changed"] = user_agent_changed
    result["device_changed"] = False
    result["activity_window"] = window
    result["signal_provenance"] = {"failed_auth_attempts": "Known-account authentication failures in this workspace during the last five minutes",
                                   "new_device": "Browser user-agent change proxy; not hardware attestation",
                                   "unusual_hour": "Workspace timezone; fixed 06:00–23:00 activity window"}
    result.update(signals=signals.model_dump(),biometric_deviation=deviation,measured_fields=['new_network','new_device','requests_per_minute','failed_auth_attempts','unusual_hour']+(['biometric_deviation'] if deviation is not None else []),unavailable_fields=(['biometric_deviation'] if deviation is None else []),sample_source='authenticated_session_observations')
    return result
