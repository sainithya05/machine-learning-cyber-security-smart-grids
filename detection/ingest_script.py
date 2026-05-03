import os
import sys
import pathlib
import django
import pandas as pd
import joblib

# Ensure project root is on sys.path so Django can import settings when run directly
ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'smartgrid_ics.settings')
django.setup()

from django.contrib.auth import get_user_model
from detection.models import NetworkTrafficRecord, AnomalyAlert

MODEL_DIR = 'detection/ml_models'
FEATURES = ['packet_length','inter_arrival_time','payload_entropy','port','num_connections','error_rate','cpu_usage','memory_usage','protocol_enc','flag_enc']

def load_models():
    clf = joblib.load(os.path.join(MODEL_DIR, 'rf_model.pkl'))
    scaler = joblib.load(os.path.join(MODEL_DIR, 'scaler.pkl'))
    le_proto = joblib.load(os.path.join(MODEL_DIR, 'le_proto.pkl'))
    le_flag = joblib.load(os.path.join(MODEL_DIR, 'le_flag.pkl'))
    le_label = None
    label_path = os.path.join(MODEL_DIR, 'le_label.pkl')
    if os.path.exists(label_path):
        le_label = joblib.load(label_path)
    return clf, scaler, le_proto, le_flag, le_label

def main():
    clf, scaler, le_proto, le_flag, le_label = load_models()
    User = get_user_model()
    user, _ = User.objects.get_or_create(username='test_user', defaults={'role':'Operator', 'email':'test@example.com'})
    df = pd.read_csv('sample_upload.csv')
    records_added = 0
    alerts_created = 0
    errors = 0
    for _, row in df.iterrows():
        try:
            try:
                proto_enc = int(le_proto.transform([row['protocol']])[0])
            except Exception:
                proto_enc = 0
            try:
                flag_enc = int(le_flag.transform([row['flag']])[0])
            except Exception:
                flag_enc = 0
            feat = [float(row['packet_length']), float(row['inter_arrival_time']), float(row['payload_entropy']), float(row['port']), float(row['num_connections']), float(row['error_rate']), float(row['cpu_usage']), float(row['memory_usage']), float(proto_enc), float(flag_enc)]
            X = pd.DataFrame([feat], columns=FEATURES)
            X_scaled = scaler.transform(X)
            raw = clf.predict(X_scaled)[0]
            prob = float(clf.predict_proba(X_scaled).max())
            if le_label is not None:
                try:
                    label = le_label.inverse_transform([int(raw)])[0]
                except Exception:
                    label = str(raw)
            else:
                label = str(raw)
            is_anomaly = (label != 'normal')
            record = NetworkTrafficRecord.objects.create(
                timestamp = pd.to_datetime(row['timestamp']),
                src_ip = row['src_ip'],
                dst_ip = row['dst_ip'],
                protocol = row['protocol'],
                packet_length = int(row['packet_length']),
                inter_arrival_time = float(row['inter_arrival_time']),
                payload_entropy = float(row['payload_entropy']),
                port = int(row['port']),
                flag = row['flag'],
                num_connections = int(row['num_connections']),
                error_rate = float(row['error_rate']),
                cpu_usage = float(row['cpu_usage']),
                memory_usage = float(row['memory_usage']),
                label = label,
                is_anomaly = is_anomaly,
                uploaded_by = user,
            )
            records_added += 1
            if is_anomaly:
                AnomalyAlert.objects.create(
                    traffic_record = record,
                    severity = 'Medium',
                    attack_type = label,
                    affected_device = row['dst_ip'],
                    protocol = row['protocol'],
                    description = f"Auto-detected (prob={prob})",
                    is_resolved = False,
                )
                alerts_created += 1
        except Exception as e:
            errors += 1
            continue
    print(f"Ingestion complete: {records_added} records, {alerts_created} alerts, {errors} errors")

if __name__ == '__main__':
    main()
