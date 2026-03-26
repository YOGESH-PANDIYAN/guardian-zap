# ZAP Scanner Setup Guide

## Step 1: Start ZAP in Daemon Mode (Required)

ZAP must be running as an API server before you start this tool.

### On Windows:
```
"C:\Program Files\OWASP\Zed Attack Proxy\zap.bat" -daemon -port 8080 -config api.key=mysecretkey
```

### On macOS:
```
/Applications/OWASP\ ZAP.app/Contents/Java/zap.sh -daemon -port 8080 -config api.key=mysecretkey
```

### On Linux:
```
./zap.sh -daemon -port 8080 -config api.key=mysecretkey
```

## Step 2: Install Python Dependencies

```
pip install flask flask-cors python-owasp-zap-v2.4 reportlab requests
```

## Step 3: Run the Backend

```
python app.py
```

## Step 4: Open the Website

Open `index.html` in your browser.

---

## Notes

- ZAP API runs on `http://localhost:8080` by default
- The API key used in this project is `mysecretkey` — you can change it in `app.py`
- Only scan websites/IPs that YOU OWN or have explicit permission to test
- Active scanning sends real attack payloads — never use on production systems without permission