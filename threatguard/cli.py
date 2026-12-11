"""ThreatGuard AI CLI (Typer + Rich).

Examples:
  python main.py scan url "https://example.com"
  python main.py scan email sample.eml
  python main.py scan file document.pdf
  python main.py scan folder ./downloads
  python main.py history
  python main.py report --scan-id 1 --format pdf
  python main.py train --dataset datasets/sample_urls.csv
  python main.py version
"""
from __future__ import annotations
import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn

from . import __version__
from .config import settings
from .core.database import ScanDatabase
from .core.logger import get_logger
from .core.report_generator import save_report
from .core.risk_engine import recommendations_for

console = Console()
log = get_logger()
app = typer.Typer(help="ThreatGuard AI - AI-Powered Multi-Format Cybersecurity Threat Detection Toolkit (v1.0: URL + Email + File)",
                  no_args_is_help=True, add_completion=False)
scan_app = typer.Typer(help="Scan a URL, email, file, or folder", no_args_is_help=True)
app.add_typer(scan_app, name="scan")

LEVEL_STYLE = {"LOW": "green", "MEDIUM": "yellow", "HIGH": "red", "CRITICAL": "bold red", "UNKNOWN": "magenta"}


def _db() -> ScanDatabase:
    return ScanDatabase()


def _persist_and_show(scan: dict, *, quiet: bool, as_json: bool, save: bool = True) -> int:
    result = scan["result"]
    scan_id = -1
    if save:
        try:
            details = {"summary": result.summary, **scan.get("details", {})}
            scan_id = _db().save(scan["name"], scan["type"], result, details)
        except Exception as e:
            log.warning("could not save scan to database: %s", e)
    doc = {"scan_id": scan_id, "name": scan["name"], "type": scan["type"],
           "risk_score": result.score, "risk_level": result.level, "classification": result.classification,
           "summary": result.summary,
           "findings": [f.to_dict() for f in result.findings],
           "recommendations": recommendations_for(result),
           "details": scan.get("details", {})}
    if as_json:
        typer.echo(json.dumps(doc, indent=2, default=str))
    elif not quiet:
        style = LEVEL_STYLE.get(result.level, "white")
        console.print(Panel(f"[bold]{scan['name']}[/bold]\n"
                            f"Risk: [bold {style}]{result.score}/100 - {result.level}[/bold {style}]   "
                            f"Classification: {result.classification}\n{result.summary}\n"
                            f"Scan ID: {scan_id}", title=f"ThreatGuard AI - {scan['type']} scan", border_style=style))
        if result.findings:
            t = Table(title="Findings", show_lines=False)
            t.add_column("+pts", justify="right"); t.add_column("Method"); t.add_column("Finding"); t.add_column("Evidence")
            for f in result.findings:
                ev = f.evidence[:90] + ("..." if len(f.evidence) > 90 else "")
                if f.confidence is not None:
                    ev += f" (conf={f.confidence})"
                t.add_row(str(f.weight), f.method, f.title, ev)
            console.print(t)
        recs = recommendations_for(result)
        if recs:
            console.print("[bold]Recommendations[/bold]")
            for r in recs:
                console.print(f"  - {r}")
        ml = (scan.get("details") or {}).get("ml")
        if ml:
            if ml.get("status") == "ok":
                console.print(f"[dim]ML: {ml.get('model')} P(phishing)={ml.get('probability_phishing')} (separate from risk score)[/dim]")
            else:
                console.print(f"[dim]ML unavailable: {ml.get('reason','')}[/dim]")
    elif as_json is False and quiet:
        typer.echo(f"[{result.level}] {result.score}/100 {scan['name']} (scan_id={scan_id})")
    return scan_id


def _run(label: str, fn, quiet: bool, as_json: bool):
    if quiet or as_json:
        return fn()
    with Progress(SpinnerColumn(), TextColumn(label), transient=True) as prog:
        prog.add_task(label, total=None)
        return fn()


# ---------------- URL ----------------
@scan_app.command("url")
def scan_url_cmd(url: str = typer.Argument(..., help="URL to analyze, e.g. https://example.com"),
                 no_online: bool = typer.Option(False, "--no-online", help="Skip VirusTotal/URLhaus/Google Safe Browsing"),
                 check_redirects: bool = typer.Option(False, "--check-redirects", help="Opt-in: limited HEAD redirect walk (SSRF-guarded)"),
                 no_ml: bool = typer.Option(False, "--no-ml", help="Disable ML model prediction"),
                 quiet: bool = typer.Option(False, "-q", "--quiet"),
                 json_out: bool = typer.Option(False, "--json")):
    """Analyze a URL (lexical + DNS/SSL + optional ML/reputation). No HTTP fetch by default."""
    from .scanners.url_scanner import scan_url
    scan = _run("Analyzing URL...", lambda: scan_url(url, online=not no_online, check_redirects=check_redirects, use_ml=not no_ml), quiet, json_out)
    _persist_and_show(scan, quiet=quiet, as_json=json_out)


# ---------------- Email ----------------
def _scan_address_flow(address: str, *, address_only: bool, imap_server, imap_port: int, folder: str,
                       limit: int, from_filter, subject_filter, password_env,
                       online: bool, no_ml: bool, quiet: bool, json_out: bool):
    """Shared flow for `scan email <address>` and `scan email-address <address>`."""
    from .scanners.imap_scanner import fetch_and_scan, get_password, scan_address_only, suggest_imap_server
    use_ml = not no_ml
    if address_only:
        scan = _run("Checking address...", lambda: scan_address_only(address), quiet, json_out)
        _persist_and_show(scan, quiet=quiet, as_json=json_out)
        if not quiet and not json_out:
            console.print("[dim]Address-only mode: no mailbox was accessed. Omit --address-only and provide an IMAP app-password for a complete scan of the emails themselves.[/dim]")
        return
    password = ""
    try:
        password = get_password(password_env)
    except RuntimeError as e:
        console.print(f"[red]Error:[/red] {e}"); raise typer.Exit(code=2)
    if not password:
        if json_out or quiet:
            console.print("[red]Error:[/red] no IMAP password available non-interactively. Set TG_IMAP_PASSWORD (or --password-env NAME) or run interactively.")
            raise typer.Exit(code=2)
        password = typer.prompt(f"IMAP password / app-password for {address}", hide_input=True)
    server = imap_server or suggest_imap_server(address)
    if not quiet and not json_out:
        console.print(f"[dim]Connecting to IMAPS {server or '<unknown>'}:{imap_port}, folder {folder}, latest {limit} message(s)...[/dim]")
    try:
        scans = _run("Fetching & scanning emails...", lambda: fetch_and_scan(
            address, password, imap_server=imap_server, imap_port=imap_port, folder=folder,
            limit=limit, search_from=from_filter, subject_contains=subject_filter,
            online=online, use_ml=use_ml, deep_attachments=True), quiet, json_out)
    except RuntimeError as e:
        console.print(f"[red]Error:[/red] {e}"); raise typer.Exit(code=2)
    finally:
        password = ""  # drop reference; never persisted
    if not scans:
        console.print("No messages matched (folder/search empty). Nothing was scanned - this is not a 'clean' result.")
        raise typer.Exit(code=1)
    if json_out:
        docs = []
        for s in scans:
            r = s["result"]
            sid = _db().save(s["name"], s["type"], r, {"summary": r.summary, **s.get("details", {})})
            docs.append({"scan_id": sid, "name": s["name"], "type": s["type"], "risk_score": r.score,
                         "risk_level": r.level, "classification": r.classification, "summary": r.summary,
                         "findings": [f.to_dict() for f in r.findings], "details": s.get("details", {})})
        typer.echo(json.dumps({"address": address, "emails_scanned": len(docs), "results": docs}, indent=2, default=str))
    elif quiet:
        for s in scans:
            _persist_and_show(s, quiet=True, as_json=False)
    else:
        for s in scans:
            _persist_and_show(s, quiet=False, as_json=False)
        t = Table(title=f"Mailbox scan summary for {address} ({len(scans)} email(s))")
        t.add_column("Subject / Name"); t.add_column("Score"); t.add_column("Level")
        for s in scans:
            subj = str((s.get("details") or {}).get("headers", {}).get("subject", s["name"]))[:60]
            t.add_row(subj, str(s["result"].score), s["result"].level)
        console.print(t)


@scan_app.command("email")
def scan_email_cmd(path: str = typer.Argument(..., help="Path to .eml file OR an email address (e.g. you@gmail.com)"),
                   online: bool = typer.Option(False, "--online", help="Also run online reputation for embedded URLs"),
                   no_ml: bool = typer.Option(False, "--no-ml"),
                   deep: bool = typer.Option(False, "--deep", help="Deep-scan attachment contents too (.eml mode)"),
                   address_only: bool = typer.Option(False, "--address-only", help="Address mode: check address/DNS only, no mailbox login"),
                   imap_server: Optional[str] = typer.Option(None, "--imap-server", help="IMAP host (auto-detected for Gmail/Outlook/Yahoo/iCloud)"),
                   imap_port: int = typer.Option(993, "--imap-port"),
                   folder: str = typer.Option("INBOX", "--folder"),
                   limit: int = typer.Option(5, "--limit", "-n", help="Latest N emails to fetch"),
                   from_filter: Optional[str] = typer.Option(None, "--from", help="Only emails from this sender/substring"),
                   subject_filter: Optional[str] = typer.Option(None, "--subject", help="Only emails whose subject contains text"),
                   password_env: Optional[str] = typer.Option(None, "--password-env", help="Env var holding IMAP password/app-password"),
                   quiet: bool = typer.Option(False, "-q", "--quiet"),
                   json_out: bool = typer.Option(False, "--json")):
    """Analyze an .eml file, OR directly an email address: fetches the mailbox via IMAPS and completely scans each email."""
    from .scanners.imap_scanner import looks_like_email
    resolved = Path(path)
    if looks_like_email(path) and not resolved.is_file():
        _scan_address_flow(path, address_only=address_only, imap_server=imap_server, imap_port=imap_port,
                           folder=folder, limit=limit, from_filter=from_filter, subject_filter=subject_filter,
                           password_env=password_env, online=online, no_ml=no_ml, quiet=quiet, json_out=json_out)
        return
    from .scanners.email_scanner import scan_email
    if not resolved.is_file():
        console.print(f"[red]Error:[/red] file not found: {path} (or pass an email address to scan a mailbox directly)"); raise typer.Exit(code=2)
    scan = _run("Analyzing email...", lambda: scan_email(resolved, online=online, use_ml=not no_ml, deep_attachments=deep), quiet, json_out)
    _persist_and_show(scan, quiet=quiet, as_json=json_out)


@scan_app.command("email-address")
def scan_email_address_cmd(address: str = typer.Argument(..., help="Email address, e.g. you@gmail.com"),
                           address_only: bool = typer.Option(False, "--address-only", help="Check address/DNS only, no login"),
                           imap_server: Optional[str] = typer.Option(None, "--imap-server"),
                           imap_port: int = typer.Option(993, "--imap-port"),
                           folder: str = typer.Option("INBOX", "--folder"),
                           limit: int = typer.Option(5, "--limit", "-n"),
                           from_filter: Optional[str] = typer.Option(None, "--from"),
                           subject_filter: Optional[str] = typer.Option(None, "--subject"),
                           password_env: Optional[str] = typer.Option(None, "--password-env"),
                           online: bool = typer.Option(False, "--online"),
                           no_ml: bool = typer.Option(False, "--no-ml"),
                           quiet: bool = typer.Option(False, "-q", "--quiet"),
                           json_out: bool = typer.Option(False, "--json")):
    """Directly enter an email address: fetch its mailbox (IMAPS, app-password) and completely scan every fetched email."""
    _scan_address_flow(address, address_only=address_only, imap_server=imap_server, imap_port=imap_port,
                       folder=folder, limit=limit, from_filter=from_filter, subject_filter=subject_filter,
                       password_env=password_env, online=online, no_ml=no_ml, quiet=quiet, json_out=json_out)


# ---------------- File ----------------
@scan_app.command("file")
def scan_file_cmd(path: str = typer.Argument(..., help="Path to file (static analysis only; never executed)"),
                 clamav: bool = typer.Option(False, "--clamav", help="Run ClamAV if clamscan is installed"),
                 no_yara: bool = typer.Option(False, "--no-yara"),
                 quiet: bool = typer.Option(False, "-q", "--quiet"),
                 json_out: bool = typer.Option(False, "--json")):
    """Malware-analyze a file statically (signature, macros, PDF active content, archives)."""
    from .scanners.file_scanner import scan_file
    resolved = Path(path)
    if not resolved.is_file():
        console.print(f"[red]Error:[/red] file not found: {path}"); raise typer.Exit(code=2)
    scan = _run("Analyzing file...", lambda: scan_file(resolved, clamav=clamav, run_yara=not no_yara), quiet, json_out)
    _persist_and_show(scan, quiet=quiet, as_json=json_out)


# ---------------- Folder ----------------
@scan_app.command("folder")
def scan_folder_cmd(path: str = typer.Argument(..., help="Folder to scan (non-recursive by default)"),
                    recursive: bool = typer.Option(False, "--recursive", "-r"),
                    quiet: bool = typer.Option(False, "-q", "--quiet"),
                    json_out: bool = typer.Option(False, "--json")):
    """Scan all files in a folder; score = worst file."""
    from .scanners.folder_scanner import scan_folder
    resolved = Path(path)
    if not resolved.is_dir():
        console.print(f"[red]Error:[/red] folder not found: {path}"); raise typer.Exit(code=2)
    scan = _run("Scanning folder...", lambda: scan_folder(resolved, recursive=recursive), quiet, json_out)
    _persist_and_show(scan, quiet=quiet, as_json=json_out)
    per = (scan.get("details") or {}).get("per_file", [])
    if per and not quiet and not json_out:
        t = Table(title="Per-file results"); t.add_column("File"); t.add_column("Score"); t.add_column("Level")
        for row in per:
            t.add_row(row["name"], str(row["risk_score"]), row["risk_level"])
        console.print(t)


# ---------------- Image / Video (v1.1 roadmap, honest stubs) ----------------
@scan_app.command("image")
def scan_image_cmd(path: str = typer.Argument(...)):
    """Image scanner - planned for v1.1 (not in v1.0)."""
    console.print("[yellow]Image scanning is not included in v1.0[/yellow] (URL + Email + File only). "
                  "Planned v1.1: EXIF/metadata, QR codes, OCR. Tip: `scan file` gives signature/hash checks.", style=None)
    raise typer.Exit(code=3)


@scan_app.command("video")
def scan_video_cmd(path: str = typer.Argument(...)):
    """Video scanner - planned for v1.1+ (not in v1.0)."""
    console.print("[yellow]Video scanning is not included in v1.0[/yellow] (URL + Email + File only). "
                  "Planned v1.1+: FFmpeg/OpenCV keyframes, QR/OCR. Tip: `scan file` gives signature/hash checks.")
    raise typer.Exit(code=3)


# ---------------- History / Report / Version / Train ----------------
@app.command("history")
def history_cmd(limit: int = typer.Option(50, "--limit", "-n", help="Max rows")):
    """Show recent scans from SQLite history."""
    rows = _db().list(limit)
    if not rows:
        console.print("No scans yet. Run e.g. [bold]python main.py scan url https://example.com[/bold]"); return
    t = Table(title=f"Scan history (latest {len(rows)})")
    for col in ("ID", "Name", "Type", "Risk", "Level", "Classification", "Time"):
        t.add_column(col)
    for r in rows:
        t.add_row(str(r["id"]), r["name"][:45], r["scan_type"], str(r["risk_score"]), r["risk_level"], r["classification"], r["timestamp"][:19])
    console.print(t)


@app.command("report")
def report_cmd(scan_id: int = typer.Option(..., "--scan-id", help="Scan ID from history"),
               fmt: str = typer.Option("txt", "--format", help="txt|json|csv|pdf"),
               out: Optional[str] = typer.Option(None, "--out", help="Output directory (default: reports/)")):
    """Generate a report file for a previous scan."""
    scan = _db().get(scan_id)
    if scan is None:
        console.print(f"[red]Error:[/red] no scan with id {scan_id}"); raise typer.Exit(code=2)
    try:
        p = save_report(scan, fmt, Path(out) if out else None)
    except ValueError as e:
        console.print(f"[red]Error:[/red] {e}"); raise typer.Exit(code=2)
    console.print(f"Report written: [bold]{p}[/bold]")


@app.command("train")
def train_cmd(dataset: str = typer.Option("datasets/sample_urls.csv", "--dataset", help="CSV: url,label (1=phishing,0=benign)"),
              out: Optional[str] = typer.Option(None, "--out", help="Model output path")):
    """Train/compare URL classifiers and save the best (by test F1) with joblib. Prints real metrics."""
    from .ml.train_model import train
    try:
        meta = train(Path(dataset), Path(out) if out else None)
    except Exception as e:
        console.print(f"[red]Training failed:[/red] {e}"); raise typer.Exit(code=2)
    t = Table(title=f"URL model comparison on {dataset} (test split: {meta['test_rows']} rows)")
    for c in ("Model", "Acc", "Prec", "Rec", "F1", "ROC-AUC", "FPR", "CV F1 mean±std"):
        t.add_column(c)
    for name, m in meta["results"].items():
        t.add_row(name, str(m["accuracy"]), str(m["precision"]), str(m["recall"]), str(m["f1"]),
                  str(m["roc_auc"]), str(m["false_positive_rate"]), f"{m['cv_f1_mean']}±{m['cv_f1_std']}")
    console.print(t)
    console.print(f"Best model: [bold]{meta['best_model']}[/bold] -> {meta['saved_to']}")
    console.print(f"[dim]{meta['note']}[/dim]")


@app.command("version")
def version_cmd():
    """Show ThreatGuard AI version and module status."""
    from .ml.predictor import predict_url
    model_path = settings.models_dir / "url_model.joblib"
    t = Table(title=f"ThreatGuard AI v{__version__} (v1.0: URL + Email + File)")
    t.add_column("Module"); t.add_column("Status")
    t.add_row("URL scanner", "available")
    t.add_row("Email scanner (.eml + direct address/IMAP)", "available")
    t.add_row("File scanner (static)", "available")
    t.add_row("Folder scanner", "available")
    t.add_row("Image scanner", "v1.1 roadmap - not in v1.0")
    t.add_row("Video scanner", "v1.1+ roadmap - not in v1.0")
    t.add_row("ML URL model", f"{'present: ' + str(model_path) if model_path.is_file() else 'not trained yet - run: python main.py train'}")
    t.add_row("VirusTotal", "configured" if settings.virustotal_api_key else "API key not set (optional)")
    t.add_row("Google Safe Browsing", "configured" if settings.google_safe_browsing_api_key else "API key not set (optional)")
    t.add_row("URLhaus", "configured" if settings.urlhaus_auth_key else "no auth key (public tier may still work)")
    console.print(t)


@app.callback(invoke_without_command=True)
def main_cb(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        console.print(Panel("[bold]ThreatGuard AI[/bold] - AI-Powered Multi-Format Cybersecurity Threat Detection Toolkit\n"
                            "v1.0 includes: URL, Email (.eml), File (static malware analysis), Folder scanners + ML + SQLite reports.\n\n"
                            "Try: [bold]python main.py scan url \"https://example.com\"[/bold]\n"
                            "     [bold]python main.py --help[/bold]  for all commands.", title="ThreatGuard AI"))
