# cristallizza.py — istruzioni per Windows

## 1. Installazione (una volta sola)
1. Installa Python 3.10 o più recente da https://www.python.org/downloads/ e spunta **"Add python.exe to PATH"**.
2. Apri **PowerShell** nella cartella dove hai salvato `cristallizza.py` ed esegui:
   ```powershell
   pip install requests warcio asn1crypto playwright
   ```
   Lo script usa **Microsoft Edge**, già presente su Windows, quindi non serve scaricare altro.
   Se preferisci il Chromium di Playwright: `python -m playwright install chromium`, poi aggiungi `--browser chromium`.

## 2. Acquisizione
```powershell
python cristallizza.py "https://www.sito.it/pagina" --operatore "Mario Rossi" --wayback
```
Viene creata una cartella `acquisizione_<sito>_<data-ora UTC>` con tutti i file, il manifesto degli hash e la marca temporale.

Opzioni utili:
| Opzione | Cosa fa |
|---|---|
| `--out D:\Prove` | cartella in cui salvare l'acquisizione |
| `--operatore "Nome"` | chi esegue l'acquisizione (finisce nel log e nei metadati) |
| `--note "testo"` | note libere (es. motivo dell'acquisizione) |
| `--wayback` | chiede anche alla Wayback Machine di archiviare la pagina (testimone terzo) |
| `--attesa 10` | secondi di attesa extra, per pagine lente |
| `--browser chrome` | usa Chrome invece di Edge |
| `--tsa URL` | usa un'altra TSA (default: FreeTSA, gratuita) |
| `--tsa-utente U` | utente per una TSA qualificata a pagamento (la password viene chiesta) |
| `--no-tsa` | salta la marca temporale |

**Marca temporale con valore legale:** FreeTSA è valida tecnicamente ma non è qualificata eIDAS.
Per un uso in giudizio acquista un servizio di marche temporali qualificate (es. Aruba, InfoCert, Namirial)
e passa il suo indirizzo RFC 3161 con `--tsa` e le credenziali con `--tsa-utente`.

## 3. Verifica (anche a distanza di anni)
```powershell
python cristallizza.py --verifica ".\acquisizione_www.sito.it_20261202T101500Z"
```
Ricalcola gli hash di ogni file, li confronta col manifesto e controlla che la marca temporale corrisponda al manifesto.

Verifica indipendente senza lo script:
- un singolo file: `Get-FileHash .\05_screenshot_completo.png -Algorithm SHA256` e confronto con `manifest.sha256`;
- la firma della marca temporale (openssl è incluso in Git for Windows), dopo aver scaricato i certificati
  di FreeTSA (`cacert.pem` e `tsa.crt` da https://freetsa.org):
  ```powershell
  openssl ts -verify -data manifest.sha256 -in manifest.sha256.tsr -CAfile cacert.pem -untrusted tsa.crt
  ```

## 4. Buone pratiche
- Non aprire né modificare i file dentro la cartella: copiala su almeno due supporti (es. disco esterno + cloud), meglio se in sola lettura o compressa in uno ZIP.
- Se la pagina richiede login, lo script vede solo la versione pubblica. In quel caso registra anche un video della navigazione.
- Lo scarto dell'orologio rispetto a un server NTP viene registrato nel log: se è grande, sincronizza l'ora di Windows prima di acquisire.
