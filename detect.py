import csv
import sys
from datetime import datetime, timedelta
from collections import defaultdict, deque

def detect(rows):
    windows = defaultdict(deque)
    alerts = []
    for row in sorted(rows, key=lambda r: datetime.fromisoformat(r['timestamp'])):
        if row['event_id'] != '4625' or not row['src_ip'] or not row['user']:
            continue
        t = datetime.fromisoformat(row['timestamp'])
        key = (row['src_ip'], row['user'])
        q = windows[key]
        while q and t-q[0] > timedelta(minutes=5):
            q.popleft()
        q.append(t)
        if len(q) == 5:
            alerts.append({'timestamp': row['timestamp'], 'src_ip': key[0], 'user': key[1], 'failures': len(q), 'technique': 'T1110.001'})
    return alerts

if __name__ == '__main__':
    with open(sys.argv[1] if len(sys.argv)>1 else 'sample-logs.csv', newline='') as f:
        alerts = detect(csv.DictReader(f))
    for alert in alerts:
        print('ALERT:', alert)
    print(f'Total alerts: {len(alerts)}')
