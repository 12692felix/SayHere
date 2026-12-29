# SayHere v1

## Run it
In the VS Code terminal, inside this folder:

    py -m venv .venv
    .venv\Scripts\python -m pip install -r requirements.txt
    .venv\Scripts\python server.py

1. Put the phone and laptop on the same Wi-Fi.
2. If Windows Firewall asks, allow Python on **private networks** only.
3. Scan the QR code with your phone.
4. Click where you want the text on the laptop, then dictate and tap Send.

## If something fails
- **Phone can't connect:** check that the Wi-Fi is marked Private in Windows. Guest and public networks often block devices from seeing each other.
- **Wrong IP address (VPN, several adapters):** find the Wi-Fi IPv4 address with `ipconfig`, then run `server.py 192.168.x.x` with your address.
- **Nothing is typed in one app:** it is probably running as administrator. Windows blocks this silently, so the phone may still say "Sent".

## The mic
The address now starts with https. Your phone warns about the certificate because your laptop made it itself. Tap **Advanced**, then **Proceed**, only for your laptop's address. Then tap **Start mic** and allow the microphone. Speech recognition needs internet.

## Safety
Use it only on Wi-Fi you trust, never share the .pem key file, and stop it with Ctrl+C when done.