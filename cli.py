#!/usr/bin/env python3
"""
cli.py - PhishGuard Command-Line Interface
Analyze one or more email files directly from the terminal.

Usage:
    python cli.py samples/phishing1.txt
    python cli.py *.txt --format json
    python cli.py samples/ --recursive --pdf
"""

import os
import sys
import json
import argparse
import glob
from datetime import datetime

# Allow running from project root
sys.path.insert(0, os.path.dirname(__file__))

from email_parser import parse_raw_text, parse_eml_bytes
from url_checker  import analyze_urls
from ml_model     import predict, load_model

# ── Color codes ────────────────────────────────────────────────────────────────
R = '\033[91m'; Y = '\033[93m'; G = '\033[92m'
C = '\033[96m'; D = '\033[2m';  B = '\033[1m'; X = '\033[0m'

VERDICT_COLOR = {'PHISHING': R, 'SUSPICIOUS': Y, 'SAFE': G}
VERDICT_ICON  = {'PHISHING': '🚨', 'SUSPICIOUS': '⚠️ ', 'SAFE': '✅'}

TRUSTED_SENDER = {
    'google.com','gmail.com','amazon.com','paypal.com','microsoft.com',
    'apple.com','facebook.com','twitter.com','linkedin.com','github.com',
    'dropbox.com','netflix.com','ebay.com','outlook.com','hotmail.com',
    'yahoo.com','icloud.com','zoom.us','slack.com',
}
PHISHING_KEYWORDS = [
    'urgent','immediately','verify','account suspended','click here',
    'update your information','confirm your details','login now',
    'reset password','unusual activity','unauthorized access','security alert',
    'your account will be','prize','winner','congratulations','claim your',
    'free iphone','social security','irs','tax refund','act now','expires',
    '24 hours','48 hours','permanent suspension','verify your identity',
    'billing information','payment declined','update payment',
]


def analyze_file(path: str) -> dict:
    """Full analysis pipeline for a single file."""
    with open(path, 'rb') as f:
        raw = f.read()

    if path.endswith('.eml'):
        parsed = parse_eml_bytes(raw)
    else:
        parsed = parse_raw_text(raw.decode('utf-8', errors='replace'))

    url_results = analyze_urls(parsed['urls'])
    ml          = predict(parsed['body'] or parsed['raw'])

    # Score
    score = 0; reasons = []
    sd = parsed['sender_domain']
    if not sd:
        score += 1; reasons.append('Sender domain missing (+1)')
    elif sd not in TRUSTED_SENDER:
        score += 2; reasons.append(f"Untrusted sender domain '{sd}' (+2)")

    mal = sum(1 for u in url_results if u.get('vt_malicious'))
    sus = sum(1 for u in url_results if not u.get('trusted') and
              (u.get('typosquatting') or u.get('suspicious_tld') or u.get('risk_score',0)>=2))
    if mal: score += mal*3; reasons.append(f'{mal} malicious URL(s) (+{mal*3})')
    if sus: score += sus*2; reasons.append(f'{sus} suspicious URL(s) (+{sus*2})')

    body_lw = (parsed['body']+' '+parsed['subject']).lower()
    kws = [k for k in PHISHING_KEYWORDS if k in body_lw]
    if kws:
        b = min(len(kws), 5); score += b
        reasons.append(f"Keywords: {', '.join(kws[:5])} (+{b})")

    if ml['label'] == 'PHISHING':
        bump = 3 if ml['probability'] >= 0.75 else 2
        score += bump
        reasons.append(f"ML: PHISHING {ml['confidence_pct']}% (+{bump})")

    suspicious_exts = {'.exe','.bat','.vbs','.js','.zip','.rar','.docm','.xlsm'}
    for att in parsed.get('attachments', []):
        if os.path.splitext(att)[1].lower() in suspicious_exts:
            score += 2; reasons.append(f'Suspicious attachment: {att} (+2)')

    verdict = 'PHISHING' if score >= 7 else 'SUSPICIOUS' if score >= 4 else 'SAFE'

    return {
        'file':             os.path.basename(path),
        'timestamp':        datetime.now().isoformat(),
        'sender':           parsed['sender'],
        'sender_domain':    parsed['sender_domain'],
        'subject':          parsed['subject'],
        'attachments':      parsed['attachments'],
        'urls':             url_results,
        'phishing_keywords': kws,
        'ml_prediction':    ml,
        'risk_score':       score,
        'verdict':          verdict,
        'reasons':          reasons,
    }


def print_report(r: dict, verbose: bool = False):
    vc  = VERDICT_COLOR.get(r['verdict'], '')
    ico = VERDICT_ICON.get(r['verdict'], '?')
    sep = '─' * 60

    print(f"\n{B}{sep}{X}")
    print(f"  {ico}  {B}{vc}{r['verdict']}{X}   {D}(score: {r['risk_score']}/12)  {r['file']}{X}")
    print(f"{B}{sep}{X}")
    print(f"  {D}Sender :{X}  {r['sender'] or '—'}")
    print(f"  {D}Domain :{X}  {r['sender_domain'] or '—'}")
    print(f"  {D}Subject:{X}  {r['subject'] or '(none)'}")

    if r['urls']:
        print(f"\n  {C}URLs ({len(r['urls'])}):{X}")
        for u in r['urls']:
            badge = 'TRUSTED' if u.get('trusted') else 'SUSPICIOUS' if u.get('typosquatting') or u.get('suspicious_tld') else 'UNKNOWN'
            bc = G if badge == 'TRUSTED' else Y if badge == 'SUSPICIOUS' else D
            print(f"    {bc}[{badge}]{X} {u['url'][:70]}")
            if u.get('flags') and verbose:
                print(f"           {D}{', '.join(u['flags'])}{X}")

    if r['phishing_keywords']:
        print(f"\n  {Y}Keywords:{X} {', '.join(r['phishing_keywords'][:8])}")

    ml = r['ml_prediction']
    mlc = R if ml['label'] == 'PHISHING' else G
    print(f"\n  {D}ML Pred:{X}  {mlc}{ml['label']}{X} ({ml['confidence_pct']}% confidence)")

    if r['reasons']:
        print(f"\n  {B}Reasons:{X}")
        for reason in r['reasons']:
            print(f"    {D}▸{X} {reason}")

    print(f"{D}{sep}{X}")


def main():
    parser = argparse.ArgumentParser(
        description='PhishGuard CLI — Phishing Email Analyzer',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python cli.py samples/phishing1.txt
  python cli.py samples/*.txt --verbose
  python cli.py samples/ --recursive
  python cli.py samples/phishing1.txt --format json
  python cli.py samples/phishing1.txt --pdf
        """
    )
    parser.add_argument('paths', nargs='+', help='Email file(s) or directory to analyze')
    parser.add_argument('--format', choices=['text', 'json'], default='text',
                        help='Output format (default: text)')
    parser.add_argument('--verbose', '-v', action='store_true',
                        help='Show extra details (URL flags, etc.)')
    parser.add_argument('--recursive', '-r', action='store_true',
                        help='Recursively scan directories')
    parser.add_argument('--pdf', action='store_true',
                        help='Generate PDF report for each email')
    parser.add_argument('--output', '-o', default='.',
                        help='Output directory for PDF reports (default: current dir)')
    args = parser.parse_args()

    # Collect files
    files = []
    for p in args.paths:
        if os.path.isdir(p):
            pattern = '**/*' if args.recursive else '*'
            for ext in ('*.eml', '*.txt'):
                files.extend(glob.glob(os.path.join(p, pattern.replace('*', ext)),
                                       recursive=args.recursive))
        elif os.path.isfile(p):
            files.append(p)
        else:
            # Glob pattern
            files.extend(glob.glob(p))

    if not files:
        print(f"{R}No email files found.{X}")
        sys.exit(1)

    print(f"\n{C}{B}PhishGuard CLI{X}  |  Analyzing {len(files)} file(s)...")

    # Pre-load model
    load_model()

    results = []
    for path in files:
        try:
            r = analyze_file(path)
            results.append(r)

            if args.format == 'json':
                print(json.dumps(r, indent=2))
            else:
                print_report(r, verbose=args.verbose)

            if args.pdf:
                try:
                    from report_generator import generate_report
                    os.makedirs(args.output, exist_ok=True)
                    base = os.path.splitext(os.path.basename(path))[0]
                    pdf_path = os.path.join(args.output, f'{base}_report.pdf')
                    generate_report(r, pdf_path)
                    print(f"  {G}✓ PDF saved:{X} {pdf_path}")
                except Exception as e:
                    print(f"  {R}PDF failed:{X} {e}")

        except Exception as e:
            print(f"\n{R}Error analyzing {path}: {e}{X}")

    # Summary
    if len(results) > 1:
        counts = {}
        for r in results:
            counts[r['verdict']] = counts.get(r['verdict'], 0) + 1
        print(f"\n{B}═══ SUMMARY ({len(results)} emails) ═══{X}")
        for v, c in sorted(counts.items()):
            vc = VERDICT_COLOR.get(v, '')
            print(f"  {vc}{v}{X}: {c}")

    # Exit code: 2 if any PHISHING, 1 if any SUSPICIOUS, 0 if all SAFE
    if any(r['verdict'] == 'PHISHING' for r in results):
        sys.exit(2)
    elif any(r['verdict'] == 'SUSPICIOUS' for r in results):
        sys.exit(1)


if __name__ == '__main__':
    main()
