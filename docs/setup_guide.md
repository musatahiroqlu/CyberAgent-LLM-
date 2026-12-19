# CyberAgent Setup Guide (Windows 11)

## 1. Local OWASP Juice Shop Lab Target

OWASP Juice Shop should be cloned strictly inside `agent_workspace/projects/` and bound locally only:

```powershell
cd C:\Users\moses\Desktop\CyberAgent\agent_workspace\projects
git clone https://github.com/juice-shop/juice-shop.git --depth 1
cd juice-shop
npm install
npm start
```

> **Note:** Check Juice Shop's `package.json` `engines.node` requirement before installing. At the time of writing, Juice Shop recommends Node.js 20/22 LTS. If a newer Node.js version causes native build issues, use a compatible LTS release. Never expose Juice Shop to `0.0.0.0` or the public internet.

Register it in **CyberAgent -> Projects & Targets**:
- Target Type: `Local Web App (URL)`
- Value: `http://localhost:3000`

## 2. Installing Optional Elevated Tools (Requires Admin)

### Nmap (Network Scanning)
```powershell
winget install --id Insecure.Nmap --exact --source winget
```
Accept the UAC prompt to install Nmap and Npcap. CyberAgent uses `-sT` (TCP connect scan) scoped to `localhost`/`127.0.0.1` by default.

### OWASP ZAP (Web App Scanning)
```powershell
winget install --id ZAP.ZAP --exact --source winget
```
Requires Java JRE. To connect CyberAgent, start ZAP in local daemon mode bound to loopback:
```powershell
& "C:\Program Files\ZAP\Zed Attack Proxy\zap.bat" -daemon -host 127.0.0.1 -port 8080 -config api.disablekey=true
```
Keep it bound to `127.0.0.1` only.

## 3. Verifying Ollama

```powershell
ollama list
Invoke-RestMethod http://localhost:11434/api/tags
```

Default configured model: `huihui_ai/dolphin3-abliterated:latest`. No extra LLM downloads are required.

## 4. Portable Node.js (Alternative if skipping UAC installer)

If you prefer not to install Node.js system-wide via MSI, you can download the official Node.js Windows `.zip` from `https://nodejs.org/dist/`, extract it to `local_tools/node/`, and add `local_tools\node` to your session `PATH` before running `npm install` and `npm run dev`.
