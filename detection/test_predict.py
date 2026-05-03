import pandas as pd, joblib, os
MODEL_DIR='detection/ml_models'

df=pd.read_csv('sample_upload.csv')
clf=joblib.load(os.path.join(MODEL_DIR,'rf_model.pkl'))
scaler=joblib.load(os.path.join(MODEL_DIR,'scaler.pkl'))
le_proto=joblib.load(os.path.join(MODEL_DIR,'le_proto.pkl'))
le_flag=joblib.load(os.path.join(MODEL_DIR,'le_flag.pkl'))
le_label=joblib.load(os.path.join(MODEL_DIR,'le_label.pkl'))
FEATURES=['packet_length','inter_arrival_time','payload_entropy','port','num_connections','error_rate','cpu_usage','memory_usage','protocol_enc','flag_enc']

for i,row in df.head(5).iterrows():
    try:
        proto_enc=int(le_proto.transform([row['protocol']])[0])
    except Exception:
        proto_enc=0
    try:
        flag_enc=int(le_flag.transform([row['flag']])[0])
    except Exception:
        flag_enc=0
    feat=[float(row['packet_length']),float(row['inter_arrival_time']),float(row['payload_entropy']),float(row['port']),float(row['num_connections']),float(row['error_rate']),float(row['cpu_usage']),float(row['memory_usage']),float(proto_enc),float(flag_enc)]
    X=pd.DataFrame([feat],columns=FEATURES)
    X_scaled=scaler.transform(X)
    raw=clf.predict(X_scaled)[0]
    prob=clf.predict_proba(X_scaled).max()
    label=le_label.inverse_transform([int(raw)])[0]
    print(i,label,prob)
