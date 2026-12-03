#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cristallizza.py - Acquisizione e cristallizzazione di una pagina web
=====================================================================

Dato un URL crea una cartella con:
  00_log_acquisizione.txt      log cronologico di ogni passaggio
  01_risposta_http.warc.gz     richieste/risposte HTTP complete (formato WARC, standard d'archivio)
  02_html_grezzo.html          HTML esattamente come inviato dal server
  02_header_http.txt           catena di redirect e header HTTP
  03_traffico_browser.har      tutto il traffico del browser durante il rendering
  04_dom_renderizzato.html     pagina dopo l'esecuzione di JavaScript (cio' che vede l'utente)
  05_screenshot_*.png          screenshot dell'intera pagina (a fasce di 8000 px se la pagina e' piu' lunga)
  06_pagina.pdf                stampa PDF della pagina
  07_testo_normalizzato.txt    testo visibile, normalizzato (per confronti futuri)
  08_certificato_tls.pem       certificato TLS del server (solo https)
  09_metadati.json             metadati tecnici: orari, NTP, IP, certificato, versioni strumenti
  manifest.sha256 / .sha512    impronte di tutti i file sopra
  manifest.sha256.tsq / .tsr   richiesta e risposta di marca temporale RFC 3161 sul manifesto
  10_log_post_manifesto.txt    log dei passaggi successivi al manifesto

Uso:
  python cristallizza.py https://esempio.it/pagina
  python cristallizza.py https://esempio.it/pagina --wayback --operatore "Mario Rossi"
  python cristallizza.py --verifica .\\acquisizione_esempio.it_20261202T101500Z

Installazione (una volta sola):
  pip install requests warcio asn1crypto playwright
  (usa Microsoft Edge gia' installato; in alternativa --browser chrome, oppure
   --browser chromium dopo aver eseguito: python -m playwright install chromium)
"""

# NB: warcio.capture_http deve essere importato PRIMA di requests
from warcio.capture_http import capture_http

import argparse
import datetime as dt
import getpass
import hashlib
import json
import os
import platform
import re
import socket
import ssl
import struct
import sys
import time
from importlib import metadata as importlib_metadata
from pathlib import Path
from urllib.parse import urlparse

import requests
from asn1crypto import tsp

VERSIONE = "1.0"
UA_PREDEFINITO = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
TSA_PREDEFINITA = "https://freetsa.org/tsr"

FILE_ESCLUSI_DAL_MANIFESTO = {
    "manifest.sha256", "manifest.sha512",
    "manifest.sha256.tsq", "manifest.sha256.tsr",
    "10_log_post_manifesto.txt",
}


# --------------------------------------------------------------------------- utilita'

def ora_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(t: dt.datetime) -> str:
    return t.isoformat(timespec="milliseconds")


class Log:
    """Scrive su console e su file, con orario UTC per ogni riga."""

    def __init__(self, percorso: Path):
        self.percorso = percorso
        self.f = open(percorso, "a", encoding="utf-8")

    def __call__(self, msg: str, livello: str = "INFO"):
        riga = f"[{iso(ora_utc())}] [{livello}] {msg}"
        print(riga, flush=True)
        self.f.write(riga + "\n")
        self.f.flush()

    def cambia_file(self, nuovo: Path):
        self.f.close()
        self.percorso = nuovo
        self.f = open(nuovo, "a", encoding="utf-8")

    def chiudi(self):
        self.f.close()


def hash_file(percorso: Path, algoritmo: str) -> str:
    h = hashlib.new(algoritmo)
    with open(percorso, "rb") as f:
        for blocco in iter(lambda: f.read(1024 * 1024), b""):
            h.update(blocco)
    return h.hexdigest()


def versione_pacchetto(nome: str) -> str:
    try:
        return importlib_metadata.version(nome)
    except Exception:
        return "non disponibile"


def nome_cartella(url: str, t: dt.datetime) -> str:
    host = urlparse(url).hostname or "pagina"
    host = re.sub(r"[^A-Za-z0-9.\-]", "_", host)
    return f"acquisizione_{host}_{t.strftime('%Y%m%dT%H%M%SZ')}"


def scarto_ntp(server: str = "pool.ntp.org", timeout: float = 5.0) -> float:
    """Restituisce lo scarto (secondi) tra orologio locale e server NTP (SNTP semplice)."""
    pacchetto = b"\x1b" + 47 * b"\0"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        t0 = time.time()
        s.sendto(pacchetto, (server, 123))
        dati, _ = s.recvfrom(48)
        t3 = time.time()
    sec, frazione = struct.unpack("!II", dati[40:48])
    ora_server = sec - 2208988800 + frazione / 2**32
    return ora_server - (t0 + t3) / 2


# --------------------------------------------------------------------------- fasi

def acquisisci_grezzo(url, cartella: Path, ua, log, meta):
    log("Fase 1 - Download diretto dal server (WARC + HTML grezzo + header)")
    warc = cartella / "01_risposta_http.warc.gz"
    with capture_http(str(warc)):
        r = requests.get(url, headers={"User-Agent": ua}, timeout=60, allow_redirects=True)

    (cartella / "02_html_grezzo.html").write_bytes(r.content)

    righe = []
    for i, risposta in enumerate(list(r.history) + [r]):
        righe.append(f"=== Risposta {i + 1}: HTTP {risposta.status_code} {risposta.reason}")
        righe.append(f"URL: {risposta.url}")
        for k, v in risposta.headers.items():
            righe.append(f"{k}: {v}")
        righe.append("")
    (cartella / "02_header_http.txt").write_text("\n".join(righe), encoding="utf-8")

    meta["download_diretto"] = {
        "url_finale": r.url,
        "status": r.status_code,
        "redirect": [h.url for h in r.history],
        "byte_html": len(r.content),
        "header_finali": dict(r.headers),
    }
    log(f"  HTTP {r.status_code}, {len(r.content)} byte, URL finale: {r.url}")


ALTEZZA_FASCIA = 8000  # px: ben sotto il limite di 16384 px oltre il quale Chromium ripete il contenuto


def screenshot_a_fasce(pagina, cartella: Path, log, meta):
    """Screenshot dell'intera pagina.

    Chromium (Edge/Chrome) non riesce a catturare in un'unica immagine pagine piu' alte di
    circa 16384 px: oltre quel limite l'immagine ripete il contenuto iniziale. Per le
    pagine lunghe lo screenshot viene quindi scattato a fasce contigue di 8000 px.
    """
    larghezza = pagina.evaluate(
        "Math.max(document.documentElement.scrollWidth, document.body ? document.body.scrollWidth : 0)")
    altezza = pagina.evaluate(
        "Math.max(document.documentElement.scrollHeight, document.body ? document.body.scrollHeight : 0)")
    larghezza = max(int(larghezza), 1)
    altezza = max(int(altezza), 1)
    info = {"larghezza_pagina_px": larghezza, "altezza_pagina_px": altezza, "file": []}

    if altezza <= ALTEZZA_FASCIA:
        nome = "05_screenshot_completo.png"
        pagina.screenshot(path=str(cartella / nome), full_page=True)
        info["file"].append({"nome": nome, "da_y": 0, "a_y": altezza})
        log(f"  Screenshot a pagina intera salvato ({larghezza}x{altezza} px)")
    else:
        n_fasce = -(-altezza // ALTEZZA_FASCIA)
        log(f"  Pagina alta {altezza} px: screenshot in {n_fasce} fasce contigue da "
            f"{ALTEZZA_FASCIA} px (limite tecnico del browser)")
        for i in range(n_fasce):
            y = i * ALTEZZA_FASCIA
            h = min(ALTEZZA_FASCIA, altezza - y)
            nome = f"05_screenshot_parte_{i + 1:02d}_di_{n_fasce:02d}.png"
            pagina.screenshot(path=str(cartella / nome), full_page=True,
                              clip={"x": 0, "y": y, "width": larghezza, "height": h})
            info["file"].append({"nome": nome, "da_y": y, "a_y": y + h})
            log(f"    {nome}: pixel verticali da {y} a {y + h}")
    meta["screenshot"] = info


def acquisisci_renderizzato(url, cartella: Path, ua, attesa, browser_scelto, log, meta):
    log("Fase 2 - Rendering con browser (DOM, HAR, screenshot, PDF, testo)")
    from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout

    with sync_playwright() as p:
        if browser_scelto == "chromium":
            browser = p.chromium.launch(headless=True)
        else:  # "msedge" o "chrome" gia' installati sul computer
            browser = p.chromium.launch(headless=True, channel=browser_scelto)
        meta["browser"] = {"motore": browser_scelto, "versione": browser.version}
        ctx = browser.new_context(
            user_agent=ua,
            viewport={"width": 1366, "height": 900},
            locale="it-IT",
            record_har_path=str(cartella / "03_traffico_browser.har"),
        )
        pagina = ctx.new_page()
        risposta = None
        try:
            risposta = pagina.goto(url, wait_until="networkidle", timeout=90_000)
        except PWTimeout:
            log("  La rete non si e' mai fermata (networkidle): proseguo con la pagina caricata",
                "AVVISO")

        # scroll fino in fondo per caricare contenuti "lazy", poi torna su
        try:
            pagina.evaluate(
                """async () => {
                    const pausa = ms => new Promise(r => setTimeout(r, ms));
                    let ultimo = -1;
                    for (let i = 0; i < 60; i++) {
                        window.scrollBy(0, window.innerHeight);
                        await pausa(400);
                        const h = document.documentElement.scrollHeight;
                        if (window.scrollY + window.innerHeight >= h && h === ultimo) break;
                        ultimo = h;
                    }
                    window.scrollTo(0, 0);
                }"""
            )
        except Exception as e:
            log(f"  Scroll automatico non riuscito: {e}", "AVVISO")

        pagina.wait_for_timeout(attesa * 1000)

        (cartella / "04_dom_renderizzato.html").write_text(pagina.content(), encoding="utf-8")
        log("  DOM renderizzato salvato")

        screenshot_a_fasce(pagina, cartella, log, meta)

        testo = pagina.inner_text("body")
        righe = [re.sub(r"\s+", " ", r).strip() for r in testo.splitlines()]
        testo_norm = "\n".join(r for r in righe if r) + "\n"
        (cartella / "07_testo_normalizzato.txt").write_text(testo_norm, encoding="utf-8")
        log("  Testo normalizzato salvato")

        try:
            pagina.emulate_media(media="screen")
            pagina.pdf(path=str(cartella / "06_pagina.pdf"), format="A4", print_background=True)
            log("  PDF salvato")
        except Exception as e:
            log(f"  PDF non generato: {e}", "AVVISO")

        meta["rendering"] = {
            "url_finale": pagina.url,
            "status": risposta.status if risposta else None,
            "titolo": pagina.title(),
            "viewport": "1366x900",
            "sha256_testo_normalizzato": hashlib.sha256(testo_norm.encode("utf-8")).hexdigest(),
        }
        ctx.close()  # scrive il file HAR
        browser.close()
    log("  File HAR salvato")


def acquisisci_rete(url, cartella: Path, log, meta):
    log("Fase 3 - Contesto di rete (DNS e certificato TLS)")
    u = urlparse(url)
    host = u.hostname
    porta = u.port or (443 if u.scheme == "https" else 80)

    try:
        ip = sorted({a[4][0] for a in socket.getaddrinfo(host, porta)})
        meta["dns"] = {"host": host, "indirizzi_ip": ip}
        log(f"  {host} -> {', '.join(ip)}")
    except Exception as e:
        log(f"  Risoluzione DNS fallita: {e}", "AVVISO")

    if u.scheme != "https":
        return
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, porta), timeout=20) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                der = s.getpeercert(binary_form=True)
                info = s.getpeercert()
                meta["tls"] = {
                    "versione_protocollo": s.version(),
                    "soggetto": [dict(x) for x in info.get("subject", [])],
                    "emittente": [dict(x) for x in info.get("issuer", [])],
                    "valido_dal": info.get("notBefore"),
                    "valido_al": info.get("notAfter"),
                    "numero_serie": info.get("serialNumber"),
                    "nomi_alternativi": [v for _, v in info.get("subjectAltName", [])],
                    "sha256_certificato": hashlib.sha256(der).hexdigest(),
                }
        (cartella / "08_certificato_tls.pem").write_text(
            ssl.DER_cert_to_PEM_cert(der), encoding="ascii")
        log(f"  Certificato TLS salvato (emesso per {host}, verificato)")
    except Exception as e:
        log(f"  Certificato TLS non acquisito: {e}", "AVVISO")


def salva_wayback(url, log, meta):
    log("Fase 4 - Richiesta di archiviazione alla Wayback Machine (testimone terzo)")
    try:
        r = requests.get("https://web.archive.org/save/" + url, timeout=180,
                         headers={"User-Agent": "cristallizza.py/" + VERSIONE})
        link = r.headers.get("Content-Location")
        link = "https://web.archive.org" + link if link else r.url
        meta["wayback"] = {"status": r.status_code, "link": link, "richiesto_il": iso(ora_utc())}
        log(f"  HTTP {r.status_code} - {link}")
    except Exception as e:
        meta["wayback"] = {"errore": str(e)}
        log(f"  Wayback non riuscita: {e}", "AVVISO")


def scrivi_manifesto(cartella: Path, log):
    log("Calcolo impronte SHA-256 e SHA-512 di tutti i file")
    file = sorted(p for p in cartella.iterdir()
                  if p.is_file() and p.name not in FILE_ESCLUSI_DAL_MANIFESTO)
    for alg in ("sha256", "sha512"):
        righe = [f"{hash_file(p, alg)} *{p.name}" for p in file]
        (cartella / f"manifest.{alg}").write_text("\n".join(righe) + "\n", encoding="utf-8")
    for p in file:
        log(f"  {hash_file(p, 'sha256')}  {p.name}")
    return cartella / "manifest.sha256"


def marca_temporale(file_manifesto: Path, tsa_url, utente, password, log):
    log(f"Richiesta marca temporale RFC 3161 a {tsa_url}")
    impronta = hashlib.sha256(file_manifesto.read_bytes()).digest()
    nonce = int.from_bytes(os.urandom(8), "big")
    richiesta = tsp.TimeStampReq({
        "version": 1,
        "message_imprint": {
            "hash_algorithm": {"algorithm": "sha256"},
            "hashed_message": impronta,
        },
        "nonce": nonce,
        "cert_req": True,
    }).dump()
    tsq = file_manifesto.with_name(file_manifesto.name + ".tsq")
    tsq.write_bytes(richiesta)

    r = requests.post(
        tsa_url, data=richiesta, timeout=60,
        headers={"Content-Type": "application/timestamp-query"},
        auth=(utente, password) if utente else None,
    )
    r.raise_for_status()
    risposta = tsp.TimeStampResp.load(r.content)
    stato = risposta["status"]["status"].native
    if stato not in ("granted", "granted_with_mods"):
        raise RuntimeError(f"La TSA ha rifiutato la richiesta: {stato} "
                           f"{risposta['status']['status_string'].native}")

    tsr = file_manifesto.with_name(file_manifesto.name + ".tsr")
    tsr.write_bytes(r.content)

    contenuto = risposta["time_stamp_token"]["content"]["encap_content_info"]["content"]
    try:
        info = contenuto.parsed
    except Exception:
        info = tsp.TSTInfo.load(contenuto.native)
    if info["message_imprint"]["hashed_message"].native != impronta:
        raise RuntimeError("L'impronta nella marca temporale NON corrisponde al manifesto")
    if info["nonce"].native != nonce:
        raise RuntimeError("Il nonce nella marca temporale non corrisponde")

    ora_marca = info["gen_time"].native
    log(f"  Marca temporale ottenuta: {ora_marca.isoformat()} "
        f"(seriale {info['serial_number'].native})")
    log(f"  Salvata in {tsr.name} (richiesta in {tsq.name})")
    return ora_marca


# --------------------------------------------------------------------------- verifica

def verifica(cartella: Path) -> int:
    print(f"Verifica di {cartella}\n")
    errori = 0
    for alg in ("sha256", "sha512"):
        m = cartella / f"manifest.{alg}"
        if not m.exists():
            print(f"[MANCANTE] {m.name}")
            errori += 1
            continue
        for riga in m.read_text(encoding="utf-8").splitlines():
            if not riga.strip():
                continue
            atteso, nome = riga.split(" *", 1)
            p = cartella / nome
            if not p.exists():
                print(f"[MANCANTE] {nome}")
                errori += 1
            elif hash_file(p, alg) != atteso:
                print(f"[ALTERATO] {nome} ({alg})")
                errori += 1
            elif alg == "sha256":
                print(f"[OK]       {nome}")

    tsr = cartella / "manifest.sha256.tsr"
    if tsr.exists():
        risposta = tsp.TimeStampResp.load(tsr.read_bytes())
        contenuto = risposta["time_stamp_token"]["content"]["encap_content_info"]["content"]
        try:
            info = contenuto.parsed
        except Exception:
            info = tsp.TSTInfo.load(contenuto.native)
        impronta = hashlib.sha256((cartella / "manifest.sha256").read_bytes()).digest()
        if info["message_imprint"]["hashed_message"].native == impronta:
            print(f"\n[OK]       Marca temporale coerente con il manifesto: "
                  f"{info['gen_time'].native.isoformat()}")
        else:
            print("\n[ALTERATO] Il manifesto non corrisponde alla marca temporale")
            errori += 1
        print("           (la firma della TSA va verificata con openssl, vedi istruzioni)")
    else:
        print("\n[AVVISO]   Nessuna marca temporale presente")

    print("\nESITO:", "INTEGRO" if errori == 0 else f"{errori} PROBLEMI")
    return 0 if errori == 0 else 1


# --------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="Cristallizza una pagina web con hash e marca temporale.")
    ap.add_argument("url", nargs="?", help="URL della pagina da acquisire")
    ap.add_argument("--out", default=".", help="cartella in cui creare l'acquisizione (default: corrente)")
    ap.add_argument("--operatore", default=None, help="nome di chi esegue l'acquisizione (per il log)")
    ap.add_argument("--note", default="", help="note libere da riportare nei metadati")
    ap.add_argument("--attesa", type=int, default=3, help="secondi di attesa extra dopo il caricamento")
    ap.add_argument("--browser", default="msedge", choices=["msedge", "chrome", "chromium"],
                    help="browser per il rendering: msedge (default, gia' presente su Windows), "
                         "chrome, oppure chromium (richiede 'python -m playwright install chromium')")
    ap.add_argument("--user-agent", default=UA_PREDEFINITO)
    ap.add_argument("--tsa", default=TSA_PREDEFINITA, help="URL del servizio di marca temporale RFC 3161")
    ap.add_argument("--tsa-utente", default=None, help="utente TSA (servizi qualificati a pagamento)")
    ap.add_argument("--tsa-password", default=None, help="password TSA (se omessa ma c'e' l'utente, viene chiesta)")
    ap.add_argument("--no-tsa", action="store_true", help="non richiedere la marca temporale")
    ap.add_argument("--wayback", action="store_true", help="salva anche una copia sulla Wayback Machine")
    ap.add_argument("--verifica", metavar="CARTELLA", help="verifica l'integrita' di un'acquisizione esistente")
    a = ap.parse_args()

    if a.verifica:
        sys.exit(verifica(Path(a.verifica)))
    if not a.url:
        ap.error("serve un URL (oppure --verifica CARTELLA)")
    if not re.match(r"^https?://", a.url, re.I):
        ap.error("l'URL deve iniziare con http:// o https://")
    if a.tsa_utente and not a.tsa_password:
        a.tsa_password = getpass.getpass("Password TSA: ")

    inizio = ora_utc()
    cartella = Path(a.out).resolve() / nome_cartella(a.url, inizio)
    cartella.mkdir(parents=True, exist_ok=False)
    log = Log(cartella / "00_log_acquisizione.txt")

    meta = {
        "strumento": f"cristallizza.py {VERSIONE}",
        "url_richiesto": a.url,
        "inizio_utc": iso(inizio),
        "inizio_ora_locale": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "operatore": a.operatore or "non indicato",
        "note": a.note,
        "user_agent": a.user_agent,
        "sistema": {
            "sistema_operativo": platform.platform(),
            "python": sys.version.split()[0],
            "pacchetti": {n: versione_pacchetto(n)
                          for n in ("requests", "warcio", "asn1crypto", "playwright")},
        },
    }

    log(f"Inizio acquisizione di {a.url}")
    log(f"Operatore: {meta['operatore']}")
    log(f"Cartella: {cartella.name}")
    try:
        s = scarto_ntp()
        meta["scarto_orologio_ntp_secondi"] = round(s, 3)
        log(f"Scarto orologio locale rispetto a pool.ntp.org: {s:+.3f} s")
    except Exception as e:
        log(f"Controllo NTP non riuscito: {e}", "AVVISO")

    fasi = [
        ("download diretto", lambda: acquisisci_grezzo(a.url, cartella, a.user_agent, log, meta)),
        ("rendering browser", lambda: acquisisci_renderizzato(a.url, cartella, a.user_agent, a.attesa, a.browser, log, meta)),
        ("contesto di rete", lambda: acquisisci_rete(a.url, cartella, log, meta)),
    ]
    if a.wayback:
        fasi.append(("wayback", lambda: salva_wayback(a.url, log, meta)))

    meta["fasi_fallite"] = []
    for nome, fase in fasi:
        try:
            fase()
        except Exception as e:
            meta["fasi_fallite"].append({"fase": nome, "errore": str(e)})
            log(f"Fase '{nome}' fallita: {e}", "ERRORE")

    meta["fine_utc"] = iso(ora_utc())
    (cartella / "09_metadati.json").write_text(
        json.dumps(meta, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    log("Metadati salvati")

    log("Chiusura di questo log: si prosegue in 10_log_post_manifesto.txt")
    log.cambia_file(cartella / "10_log_post_manifesto.txt")
    manifesto = scrivi_manifesto(cartella, log)
    log(f"SHA-256 del manifesto: {hash_file(manifesto, 'sha256')}")

    if not a.no_tsa:
        try:
            marca_temporale(manifesto, a.tsa, a.tsa_utente, a.tsa_password, log)
        except Exception as e:
            log(f"Marca temporale NON ottenuta: {e}", "ERRORE")

    log("Acquisizione terminata")
    if meta["fasi_fallite"]:
        log(f"ATTENZIONE: fasi fallite: {', '.join(f['fase'] for f in meta['fasi_fallite'])}", "AVVISO")
    log.chiudi()
    print(f"\nRisultato in: {cartella}")


if __name__ == "__main__":
    main()
