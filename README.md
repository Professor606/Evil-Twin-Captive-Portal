# Evil Twin Captive Portal

> **DISCLAIMER**: This project is for **educational purposes only**. The use of this software on networks or devices you do not own or have permission to test is illegal and unethical. The author assumes no responsibility for misuse.

This project implements a captive portal that mimics a legitimate Wi-Fi login page to capture password and handle verification against a captured handshake. It uses `hostapd` for the access point, `dnsmasq` for DNS spoofing, `hashcat` for password verification against a captured handshake, and a Express.js server to handle the backend and serve the Captive Portal.

## Prerequisites

Before running the tool, ensure you have the following:

1.  **WiFi Handshake File**: You MUST place a valid WPA handshake file named `wifi.hc22000` in the **root directory** of this project. This file is used by `hashcat` to verify password attempts in real-time.
2.  **Wireless Adapter**: A Wi-Fi adapter that supports **Master Mode (AP Mode)** and **Monitor Mode**.
3.  **OS**: Linux (Kali Linux, Ubuntu, etc.).
4.  **Dependencies**: `hostapd`, `dnsmasq`, `hashcat`, `node`, `npm`. The start script will attempt to install these if incorrect versions are found, but having them pre-installed is recommended.

## How to Use

We have automated the setup process with a script.

1.  **Prepare the Environment**:
    *   Ensure `wifi.hc22000` is in the project root.
    *   Ensure your custom frontend is in the `public/` folder.

2.  **Run the Tool**:
    ```bash
    sudo ./start.sh
    ```

3.  **Follow the Interactive Prompts**:
    The script will guide you through:
    *   Selecting your wireless interface.
    *   Choosing an SSID (Network Name) for the Evil Twin access point.

4.  **During the Attack**:
    *   The tool will launch the AP and the captive portal server.
    *   Victims connecting to the fake AP will be redirected to your captive portal (`public/index.html`).
    *   When a victim enters a password, it is verified against the `wifi.hc22000` handshake file using `hashcat`.
    *   **Logs**: Check the terminal output or `server.log` for password attempts.

5.  **Stop the Attack**:
    *   Press **Ctrl+C** in the terminal. The script will automatically clean up network settings (flush iptables, kill processes) and exit safely.

## Project Structure

*   `server.js`: The Node.js server logic.
*   `public/`: Directory for your captive portal HTML/CSS/JS (You need to create this).
*   `wifi.hc22000`: Your target network's captured handshake (Required).
*   `start.sh`: Shell script to automate the attack setup.
*   `server.log`: Log file for captured attempts.
