import streamlit as st
from scapy.all import sniff
import pandas as pd
import os

# 🎨 Background Styling
st.markdown("""
<style>
.stApp {
    background-image: url("https://images.unsplash.com/photo-1550751827-4bd374c3f58b");
    background-size: cover;
    background-attachment: fixed;
    color: white;
}
h1, h2, h3 {
    color: #00ffcc;
}
</style>
""", unsafe_allow_html=True)

# 🏷️ Title
st.title("🔐 Intelligent Network Security System (Firewall + Packet Analyzer)")
st.write("""
This system monitors network traffic in real-time, detects suspicious activities,
and allows users to block harmful IP addresses while protecting safe local connections.
""")
st.image("https://cdn-icons-png.flaticon.com/512/3064/3064197.png", width=100)


# 🧠 Session State
if "blocked_ips" not in st.session_state:
    st.session_state.blocked_ips = []

if "logs" not in st.session_state:
    st.session_state.logs = []

if "ip_count" not in st.session_state:
    st.session_state.ip_count = {}

# 🧠 IP Classification Function
def classify_ip(ip):
    if ip.startswith("192.168") or ip.startswith("10.") or ip == "127.0.0.1":
        return "🟢 Safe (Local)"
    else:
        return "🌍 Public"

# 🚨 Threat Detection
def detect_status(ip):
    if ip in st.session_state.blocked_ips:
        return "❌ Blocked"
    elif st.session_state.ip_count.get(ip, 0) > 5:
        return "⚠️ Suspicious"
    else:
        return "✅ Allowed"

# 🔐 Sidebar
st.sidebar.header("🚫 Firewall Control")

ip_input = st.sidebar.text_input("Enter IP to block")

real_block = st.sidebar.checkbox("⚡ Enable Real Blocking (Admin Required)")

if st.sidebar.button("Block IP"):
    if ip_input:
        # ⚠️ Prevent blocking local IP
        if ip_input.startswith("192.168") or ip_input == "127.0.0.1":
            st.sidebar.error("⚠️ Cannot block LOCAL IP!")
        else:
            if ip_input not in st.session_state.blocked_ips:
                st.session_state.blocked_ips.append(ip_input)

                # 💀 Real blocking (optional)
                if real_block:
                    os.system(f'netsh advfirewall firewall add rule name="Block {ip_input}" dir=out action=block remoteip={ip_input}')

                st.sidebar.success(f"{ip_input} blocked!")
            else:
                st.sidebar.warning("Already blocked!")

st.sidebar.write("Blocked IPs:")
st.sidebar.write(st.session_state.blocked_ips)

# 📡 Packet Processing
def process_packet(packet):
    try:
        if packet.haslayer("IP"):
            src = packet["IP"].src
            dst = packet["IP"].dst

            # Count packets
            st.session_state.ip_count[src] = st.session_state.ip_count.get(src, 0) + 1

            ip_type = classify_ip(src)
            status = detect_status(src)

            st.session_state.logs.append({
                "Source IP": src,
                "Destination IP": dst,
                "Type": ip_type,
                "Packets": st.session_state.ip_count[src],
                "Status": status
            })
    except:
        pass

# ▶️ Start Monitoring
if st.button("Start Monitoring"):
    st.session_state.logs = []   # clear logs
    st.session_state.ip_count = {}
    st.success("📡 Monitoring Started...")
    sniff(prn=process_packet, count=20)

# 📊 Show Logs
if st.session_state.logs:
    st.subheader("📊 Network Traffic Logs")
    df = pd.DataFrame(st.session_state.logs)
    st.dataframe(df)
else:
    st.info("Click 'Start Monitoring' to capture packets.")

st.markdown("---")
st.write("👩‍💻 Developed by: Khatija Begum and Suhana Begum | B.Tech 2nd Year Project")