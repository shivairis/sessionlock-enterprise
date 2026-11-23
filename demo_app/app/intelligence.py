"""Local ML inference. Training data is synthetic; no production accuracy claim."""
from pathlib import Path
from functools import lru_cache
import numpy as np
import joblib
import hashlib
from io import BytesIO
from pydantic import BaseModel, Field

FEATURES=['new_network','new_device','requests_per_minute','biometric_deviation','failed_auth_attempts','unusual_hour']
class Signals(BaseModel):
    new_network: int = Field(0,ge=0,le=1)
    new_device: int = Field(0,ge=0,le=1)
    requests_per_minute: float = Field(15,ge=0,le=10000,allow_inf_nan=False)
    biometric_deviation: float = Field(0.1,ge=0,le=1,allow_inf_nan=False)
    failed_auth_attempts: int = Field(0,ge=0,le=1000)
    unusual_hour: int = Field(0,ge=0,le=1)

MODEL_DIR=Path(__file__).resolve().parents[2]/'instance'/'models'
@lru_cache(maxsize=2)
def load_models(version="3.1.0"):
    filename = {"3.1.0": "triage-v3-1.joblib", "4.0.0": "triage-v4.joblib"}[version]
    path=MODEL_DIR/filename
    if path.exists():
        artifact = path.read_bytes()
        bundle = joblib.load(BytesIO(artifact))
        bundle["artifact_sha256"] = hashlib.sha256(artifact).hexdigest()
        return bundle
    if version != "3.1.0":
        raise RuntimeError("The selected research model has not been trained")
    return train_models()

def train_models():
    from app.model_training import train
    import tempfile
    result = train(FEATURES)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=MODEL_DIR, delete=False) as staged:
        path = Path(staged.name)
    try:
        joblib.dump(result, path, compress=3)
        path.replace(MODEL_DIR / 'triage-v3-1.joblib')
    finally:
        path.unlink(missing_ok=True)
    return result

def analyze(signals:Signals, model_version="3.1.0"):
    bundle=load_models(model_version); values=signals.model_dump(); vector=np.array([[values[k] for k in FEATURES]])
    from app.model_training import calibrate

    raw = bundle["classifier"].predict_proba(vector)[:, 1]
    probability = float(calibrate(bundle["calibrator"], raw)[0])
    anomalous = int(bundle['anomaly'].predict(vector)[0]) == -1
    findings=[]
    for condition,message in [(signals.new_network,'Network differs from the trusted context'),(signals.new_device,'Device differs from the trusted context'),(signals.requests_per_minute>85,'Request rate exceeds the training scenario baseline'),(signals.biometric_deviation>.5,'Behavioral deviation is elevated'),(signals.failed_auth_attempts>=3,'Repeated authentication failures'),(signals.unusual_hour,'Activity occurs outside the expected time window')]:
        if condition:findings.append(message)
    level='high' if probability>=.7 else 'medium' if probability>=.3 else 'low'
    return {'risk_probability':round(probability,4),'anomalous':anomalous,'level':level,'findings':findings,'recommendation':{'high':'Investigate the session and consider revocation after reviewing evidence.','medium':'Require additional verification and review recent activity.','low':'Continue monitoring; no elevated signals identified.'}[level],'model_version':bundle['metadata']['version'],'model_artifact_sha256':bundle.get('artifact_sha256'),'source':'local_ml','limitation':'Trained and evaluated on synthetic scenarios. Production accuracy has not been established.'}
