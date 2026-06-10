#!/usr/bin/env python3
"""
NIDS Dashboard Report Generator
Reads session_report.json and alerts.jsonl → outputs HTML report.
"""

import json
import os
from datetime import datetime
from collections import defaultdict

REPORT_JSON  = "reports/session_report.json"
ALERTS_JSONL = "alerts/alerts.jsonl"
HTML_OUT     = "reports/nids_report.html"


def load_json(path):
    with open(path) as f:
        return json.load(f)


def load_jsonl(path):
    records = []
    if not os.path.exists(path):
        return records
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return records


def severity_badge(sev):
    colours = {
        "CRITICAL": "#e74c3c",
        "HIGH":     "#e67e22",
        "MEDIUM":   "#f1c40f",
        "LOW":      "#3498db",
        "INFO":     "#95a5a6",
    }
    c = colours.get(sev, "#999")
    return f'<span style="background:{c};color:#fff;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:bold">{sev}</span>'


def action_badge(action):
    colours = {
        "BLOCKED":     "#c0392b",
        "QUARANTINED": "#8e44ad",
        "RATE_LIMITED":"#e67e22",
        "LOGGED":      "#27ae60",
    }
    base = action.split()[0]
    c = colours.get(base, "#888")
    return f'<span style="background:{c};color:#fff;padding:2px 8px;border-radius:4px;font-size:12px">{action}</span>'


def generate_html(report: dict, alerts: list) -> str:
    # ── Compute stats ──
    by_sev   = defaultdict(int)
    by_cat   = defaultdict(int)
    by_action= defaultdict(int)
    by_rule  = defaultdict(int)

    for a in alerts:
        by_sev[a["severity"]] += 1
        by_cat[a["category"]] += 1
        by_action[a.get("action_taken", "LOGGED").split()[0]] += 1
        by_rule[f"[{a['rule_id']}] {a['message'][:50]}"] += 1

    top_rules   = sorted(by_rule.items(),   key=lambda x: x[1], reverse=True)[:8]
    top_ips_raw = report.get("alert_summary", {}).get("top_threat_ips", [])

    summary = report.get("alert_summary", {})
    pkt_total  = report.get("packets_inspected", 0)
    pkt_clean  = report.get("packets_clean", 0)
    pkt_bad    = report.get("packets_malicious", 0)
    blocked    = len(report.get("blocked_ips", []))
    quarantine = len(report.get("quarantined_ips", []))

    detection_rate = round(pkt_bad / pkt_total * 100, 1) if pkt_total else 0

    # ── Gauge chart data ──
    gauge_js = f"""
    const ctx = document.getElementById('gaugeChart').getContext('2d');
    new Chart(ctx, {{
      type: 'doughnut',
      data: {{
        labels: ['Clean','Malicious'],
        datasets: [{{
          data: [{pkt_clean}, {pkt_bad}],
          backgroundColor: ['#27ae60','#e74c3c'],
          borderWidth: 0
        }}]
      }},
      options: {{
        cutout: '70%',
        plugins: {{ legend: {{ position: 'bottom' }}, tooltip: {{ enabled: true }} }}
      }}
    }});
    """

    # Category bar chart
    cat_labels = json.dumps(list(by_cat.keys()))
    cat_vals   = json.dumps(list(by_cat.values()))
    cat_js = f"""
    const ctx2 = document.getElementById('catChart').getContext('2d');
    new Chart(ctx2, {{
      type: 'bar',
      data: {{
        labels: {cat_labels},
        datasets: [{{
          label: 'Alerts',
          data: {cat_vals},
          backgroundColor: ['#e74c3c','#e67e22','#f1c40f','#3498db','#9b59b6','#1abc9c','#e91e63','#00bcd4']
        }}]
      }},
      options: {{
        indexAxis: 'y',
        plugins: {{ legend: {{ display: false }} }},
        scales: {{ x: {{ beginAtZero: true }} }}
      }}
    }});
    """

    # Severity donut
    sev_order  = ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]
    sev_labels = [s for s in sev_order if by_sev.get(s)]
    sev_vals   = [by_sev[s] for s in sev_labels]
    sev_colors = ["#e74c3c","#e67e22","#f1c40f","#3498db","#95a5a6"][:len(sev_labels)]
    sev_js = f"""
    const ctx3 = document.getElementById('sevChart').getContext('2d');
    new Chart(ctx3, {{
      type: 'doughnut',
      data: {{
        labels: {json.dumps(sev_labels)},
        datasets: [{{
          data: {json.dumps(sev_vals)},
          backgroundColor: {json.dumps(sev_colors)},
          borderWidth: 2
        }}]
      }},
      options: {{ plugins: {{ legend: {{ position: 'bottom' }} }} }}
    }});
    """

    # ── Alert table rows ──
    table_rows = ""
    for a in sorted(alerts, key=lambda x: x["timestamp"], reverse=True)[:100]:
        ts = a["timestamp"][:19].replace("T"," ")
        table_rows += f"""
        <tr>
          <td style="font-size:12px;color:#aaa">{ts}</td>
          <td>{severity_badge(a['severity'])}</td>
          <td><span style="background:#2a2a3a;padding:2px 6px;border-radius:4px;font-size:12px">{a['category']}</span></td>
          <td style="font-size:12px">{a['src_ip']}:{a['src_port']}</td>
          <td style="font-size:12px">{a['dst_ip']}:{a['dst_port']}</td>
          <td style="font-size:12px;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"
              title="{a['message']}">{a['message']}</td>
          <td>{action_badge(a.get('action_taken','LOGGED'))}</td>
        </tr>"""

    # ── Blocked IP list ──
    blocked_rows = ""
    for ip in report.get("blocked_ips", []):
        q = "🔴 QUARANTINED" if ip in report.get("quarantined_ips", []) else "🟠 BLOCKED"
        score = dict(top_ips_raw).get(ip, "—")
        blocked_rows += f"<tr><td>{ip}</td><td>{q}</td><td>{score}</td></tr>"

    # ── Top rules ──
    rule_rows = ""
    for rule, cnt in top_rules:
        rule_rows += f"<tr><td style='font-size:12px'>{rule}</td><td style='text-align:right'><strong>{cnt}</strong></td></tr>"

    # ── HTML ──
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NIDS Session Report</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:'Segoe UI',system-ui,sans-serif;background:#0d0d1a;color:#e0e0e0;min-height:100vh}}
  .header{{background:linear-gradient(135deg,#1a1a2e 0%,#16213e 50%,#0f3460 100%);
           padding:32px 40px;border-bottom:2px solid #e74c3c}}
  .header h1{{font-size:28px;color:#fff;letter-spacing:1px}}
  .header h1 span{{color:#e74c3c}}
  .header p{{color:#aaa;margin-top:6px;font-size:14px}}
  .badge-row{{display:flex;gap:12px;margin-top:14px;flex-wrap:wrap}}
  .badge{{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.15);
          padding:4px 12px;border-radius:20px;font-size:12px;color:#ccc}}
  .container{{max-width:1300px;margin:0 auto;padding:30px 20px}}
  .grid{{display:grid;gap:20px}}
  .grid-4{{grid-template-columns:repeat(4,1fr)}}
  .grid-3{{grid-template-columns:repeat(3,1fr)}}
  .grid-2{{grid-template-columns:repeat(2,1fr)}}
  .card{{background:#12122a;border:1px solid #1e1e3e;border-radius:12px;padding:20px}}
  .card h3{{font-size:13px;color:#888;text-transform:uppercase;letter-spacing:1px;margin-bottom:12px}}
  .kpi{{font-size:36px;font-weight:700;color:#fff}}
  .kpi.red{{color:#e74c3c}} .kpi.orange{{color:#e67e22}}
  .kpi.green{{color:#27ae60}} .kpi.blue{{color:#3498db}}
  .kpi.purple{{color:#9b59b6}}
  .kpi-sub{{font-size:12px;color:#666;margin-top:4px}}
  canvas{{max-height:220px}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  th{{text-align:left;padding:10px 12px;background:#0a0a1a;color:#888;
     font-size:11px;text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid #1e1e3e}}
  td{{padding:9px 12px;border-bottom:1px solid #1a1a2a;vertical-align:middle}}
  tr:hover td{{background:#16162e}}
  .section-title{{font-size:18px;font-weight:600;color:#fff;margin:30px 0 14px;
                  border-left:4px solid #e74c3c;padding-left:12px}}
  .alert-log-wrap{{overflow-x:auto;max-height:460px;overflow-y:auto}}
  .alert-log-wrap::-webkit-scrollbar{{width:6px;height:6px}}
  .alert-log-wrap::-webkit-scrollbar-track{{background:#0d0d1a}}
  .alert-log-wrap::-webkit-scrollbar-thumb{{background:#333;border-radius:3px}}
  @media(max-width:900px){{
    .grid-4{{grid-template-columns:repeat(2,1fr)}}
    .grid-3{{grid-template-columns:1fr}}
    .grid-2{{grid-template-columns:1fr}}
  }}
</style>
</head>
<body>

<div class="header">
  <h1>🛡 NIDS — <span>Intrusion Detection Report</span></h1>
  <p>Session ended {report.get('end_time','')[:19].replace('T',' ')} UTC &nbsp;|&nbsp;
     Started {report.get('start_time','')[:19].replace('T',' ')} UTC</p>
  <div class="badge-row">
    <span class="badge">🔍 Rules Engine Active</span>
    <span class="badge">⚡ Real-time Analysis</span>
    <span class="badge">🤖 Automated Response</span>
    <span class="badge">📊 {len(alerts)} Alerts Generated</span>
  </div>
</div>

<div class="container">

  <!-- KPIs -->
  <div class="grid grid-4">
    <div class="card">
      <h3>Packets Inspected</h3>
      <div class="kpi blue">{pkt_total:,}</div>
      <div class="kpi-sub">Total network packets analysed</div>
    </div>
    <div class="card">
      <h3>Malicious Packets</h3>
      <div class="kpi red">{pkt_bad:,}</div>
      <div class="kpi-sub">Detection rate: {detection_rate}%</div>
    </div>
    <div class="card">
      <h3>IPs Blocked</h3>
      <div class="kpi orange">{blocked}</div>
      <div class="kpi-sub">{quarantine} quarantined</div>
    </div>
    <div class="card">
      <h3>Critical Alerts</h3>
      <div class="kpi red">{by_sev.get('CRITICAL', 0)}</div>
      <div class="kpi-sub">High: {by_sev.get('HIGH',0)} &nbsp; Medium: {by_sev.get('MEDIUM',0)}</div>
    </div>
  </div>

  <!-- Charts -->
  <div class="grid grid-3" style="margin-top:20px">
    <div class="card">
      <h3>Traffic Breakdown</h3>
      <canvas id="gaugeChart"></canvas>
    </div>
    <div class="card">
      <h3>Alerts by Category</h3>
      <canvas id="catChart"></canvas>
    </div>
    <div class="card">
      <h3>Alerts by Severity</h3>
      <canvas id="sevChart"></canvas>
    </div>
  </div>

  <!-- Top rules + blocked IPs -->
  <div class="grid grid-2" style="margin-top:20px">
    <div class="card">
      <h3>Top Triggered Rules</h3>
      <table>
        <thead><tr><th>Rule</th><th style="text-align:right">Hits</th></tr></thead>
        <tbody>{rule_rows}</tbody>
      </table>
    </div>
    <div class="card">
      <h3>Blocked / Quarantined IPs</h3>
      <table>
        <thead><tr><th>IP Address</th><th>Status</th><th>Threat Score</th></tr></thead>
        <tbody>{blocked_rows if blocked_rows else '<tr><td colspan=3 style="color:#666;text-align:center">No IPs blocked this session</td></tr>'}</tbody>
      </table>
    </div>
  </div>

  <!-- Alert log -->
  <div class="section-title">📋 Alert Log (last 100)</div>
  <div class="card">
    <div class="alert-log-wrap">
      <table>
        <thead>
          <tr>
            <th>Timestamp</th><th>Severity</th><th>Category</th>
            <th>Source</th><th>Destination</th><th>Message</th><th>Action</th>
          </tr>
        </thead>
        <tbody>{table_rows if table_rows else '<tr><td colspan=7 style="color:#666;text-align:center;padding:20px">No alerts recorded</td></tr>'}</tbody>
      </table>
    </div>
  </div>

  <p style="text-align:center;color:#333;font-size:12px;margin-top:30px;padding-bottom:20px">
    Generated by NIDS Engine · {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
  </p>
</div>

<script>
{gauge_js}
{cat_js}
{sev_js}
</script>
</body>
</html>"""

    return html


def main():
    print("Loading session data...")
    try:
        report = load_json(REPORT_JSON)
    except FileNotFoundError:
        print(f"ERROR: {REPORT_JSON} not found. Run nids_engine.py first.")
        return

    alerts = load_jsonl(ALERTS_JSONL)
    print(f"  Loaded {len(alerts)} alerts")

    html = generate_html(report, alerts)

    with open(HTML_OUT, "w") as f:
        f.write(html)

    # Keep root copy in sync so opening nids_report.html shows the live session
    with open("nids_report.html", "w") as f:
        f.write(html)

    print(f"  Report written → {HTML_OUT}")
    print(f"  Report written → nids_report.html")
    print("Done.")


if __name__ == "__main__":
    main()
