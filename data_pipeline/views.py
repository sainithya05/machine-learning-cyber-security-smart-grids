
import pandas as pd
import numpy as np
import joblib
import os

from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.utils import timezone

from .models import DataIngestionLog
from detection.models import NetworkTrafficRecord, AnomalyAlert

MODEL_DIR = 'detection/ml_models/'

FEATURE_COLUMNS = [
    'packet_length',
    'inter_arrival_time',
    'payload_entropy',
    'port',
    'num_connections',
    'error_rate',
    'cpu_usage',
    'memory_usage',
    'protocol_enc',
    'flag_enc',
]

REQUIRED_COLUMNS = [
    'timestamp', 'src_ip', 'dst_ip', 'protocol',
    'packet_length', 'inter_arrival_time', 'payload_entropy',
    'port', 'flag', 'num_connections', 'error_rate',
    'cpu_usage', 'memory_usage',
]

SEVERITY_MAP = {
    'normal':             None,
    'DoS':                'Critical',
    'Replay':             'Medium',
    'FalseDataInjection': 'High',
    'UnauthorizedAccess': 'High',
    'ScanProbe':          'Medium',
}


def load_models():
    clf      = joblib.load(os.path.join(MODEL_DIR, 'rf_model.pkl'))
    scaler   = joblib.load(os.path.join(MODEL_DIR, 'scaler.pkl'))
    le_proto = joblib.load(os.path.join(MODEL_DIR, 'le_proto.pkl'))
    le_flag  = joblib.load(os.path.join(MODEL_DIR, 'le_flag.pkl'))
    # optional label encoder for multi-class attack labels
    le_label = None
    label_path = os.path.join(MODEL_DIR, 'le_label.pkl')
    if os.path.exists(label_path):
        le_label = joblib.load(label_path)
    return clf, scaler, le_proto, le_flag


@login_required
def upload_data(request):
    if request.method == 'POST' and request.FILES.get('csv_file'):
        csv_file = request.FILES['csv_file']

        # ── Validate file type ────────────────────────────────────────
        if not csv_file.name.endswith('.csv'):
            DataIngestionLog.objects.create(
                source=csv_file.name,
                records_added=0,
                status='failed',
                ingested_by=request.user,
            )
            messages.error(request, 'Only CSV files are allowed.')
            return redirect('data_pipeline:upload')

        try:
            df = pd.read_csv(csv_file)
        except Exception as e:
            DataIngestionLog.objects.create(
                source=getattr(csv_file, 'name', 'upload'),
                records_added=0,
                status='failed',
                ingested_by=request.user,
            )
            messages.error(request, f'Failed to read CSV: {e}')
            return redirect('data_pipeline:upload')

        # ── Validate required columns ─────────────────────────────────
        missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
        if missing:
            DataIngestionLog.objects.create(
                source=csv_file.name,
                records_added=0,
                status='failed',
                ingested_by=request.user,
            )
            messages.error(request, f'Missing columns: {", ".join(missing)}')
            return redirect('data_pipeline:upload')

        # ── Load ML models ────────────────────────────────────────────
        try:
            clf, scaler, le_proto, le_flag = load_models()
        except Exception as e:
            DataIngestionLog.objects.create(
                source=csv_file.name,
                records_added=0,
                status='failed',
                ingested_by=request.user,
            )
            messages.error(request, f'ML model not found. Train the model first. ({e})')
            return redirect('data_pipeline:upload')

        records_added  = 0
        alerts_created = 0
        errors         = 0

        for _, row in df.iterrows():
            try:
                # ── Encode categorical features ────────────────────────
                try:
                    proto_enc = int(le_proto.transform([row['protocol']])[0])
                except Exception:
                    proto_enc = 0
                try:
                    flag_enc = int(le_flag.transform([row['flag']])[0])
                except Exception:
                    flag_enc = 0

                # ── Build named DataFrame to avoid sklearn warning ─────
                feature_df = pd.DataFrame([{
                    'packet_length':      float(row['packet_length']),
                    'inter_arrival_time': float(row['inter_arrival_time']),
                    'payload_entropy':    float(row['payload_entropy']),
                    'port':               float(row['port']),
                    'num_connections':    float(row['num_connections']),
                    'error_rate':         float(row['error_rate']),
                    'cpu_usage':          float(row['cpu_usage']),
                    'memory_usage':       float(row['memory_usage']),
                    'protocol_enc':       float(proto_enc),
                    'flag_enc':           float(flag_enc),
                }], columns=FEATURE_COLUMNS)

                # ── Scale + Predict ────────────────────────────────────
                features_scaled  = scaler.transform(feature_df)
                # Predict numeric label (if label encoder was used during training)
                raw_pred = clf.predict(features_scaled)[0]
                confidence = round(float(clf.predict_proba(features_scaled).max()), 4)
                # decode label if encoder exists
                if 'le_label' in globals() or os.path.exists(os.path.join(MODEL_DIR, 'le_label.pkl')):
                    # reload safely per-request
                    try:
                        le_label = joblib.load(os.path.join(MODEL_DIR, 'le_label.pkl'))
                        predicted_label = le_label.inverse_transform([int(raw_pred)])[0]
                    except Exception:
                        predicted_label = str(raw_pred)
                else:
                    predicted_label = str(raw_pred)
                is_anomaly = (predicted_label != 'normal')

                # ── Save traffic record ────────────────────────────────
                # parse timestamp into aware datetime
                try:
                    ts = pd.to_datetime(row['timestamp'])
                    if ts.tzinfo is None:
                        ts = timezone.make_aware(ts, timezone.get_current_timezone())
                except Exception:
                    ts = None

                record = NetworkTrafficRecord.objects.create(
                    timestamp          = ts or row['timestamp'],
                    src_ip             = row['src_ip'],
                    dst_ip             = row['dst_ip'],
                    protocol           = row['protocol'],
                    packet_length      = int(row['packet_length']),
                    inter_arrival_time = float(row['inter_arrival_time']),
                    payload_entropy    = float(row['payload_entropy']),
                    port               = int(row['port']),
                    flag               = row['flag'],
                    num_connections    = int(row['num_connections']),
                    error_rate         = float(row['error_rate']),
                    cpu_usage          = float(row['cpu_usage']),
                    memory_usage       = float(row['memory_usage']),
                    label              = predicted_label,
                    is_anomaly         = is_anomaly,
                    uploaded_by        = request.user,
                )
                records_added += 1

                # ── Create alert if anomaly ────────────────────────────
                if is_anomaly:
                    severity = SEVERITY_MAP.get(predicted_label, 'Medium')
                    AnomalyAlert.objects.create(
                        traffic_record  = record,
                        attack_type     = predicted_label,
                        severity        = severity,
                        affected_device = row['dst_ip'],
                        protocol        = row['protocol'],
                        description     = f"Detected by model (confidence={confidence}) from {row.get('src_ip')}",
                        is_resolved     = False,
                    )
                    alerts_created += 1

            except Exception as e:
                errors += 1
                continue

        # ── Log the ingestion ─────────────────────────────────────────
        DataIngestionLog.objects.create(
            source        = csv_file.name,
            records_added = records_added,
            status        = 'success' if errors == 0 else 'partial',
            ingested_by   = request.user,       # ✅ now works
        )

        messages.success(
            request,
            f'✅ Upload complete: {records_added} records saved, '
            f'{alerts_created} anomalies detected, '
            f'{errors} rows skipped.'
        )
        return redirect('detection:alerts')

    return render(request, 'data_pipeline/upload.html', {
        'required_cols': REQUIRED_COLUMNS
    })



@login_required
def ingestion_logs(request):
    logs = DataIngestionLog.objects.order_by('-ingested_at')
    if not (request.user.is_staff or getattr(request.user, 'role', '') == 'Admin'):
        logs = logs.filter(ingested_by=request.user)
    return render(request, 'data_pipeline/logs.html', {'logs': logs})
