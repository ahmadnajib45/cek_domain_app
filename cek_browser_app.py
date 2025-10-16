import streamlit as st
import requests
import json

# ================================
# Ganti dengan API key kamu sendiri
API_KEY = "{api_key}"   # << ganti di sini
# ================================

SAFE_BROWSING_URL = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={API_KEY}"

def cek_domain_berbahaya(url):
    payload = {
        "client": {
            "clientId": "streamlit-checker",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [
                {"url": url}
            ]
        }
    }

    response = requests.post(SAFE_BROWSING_URL, json=payload)

    if response.status_code == 200:
        data = response.json()
        if "matches" in data:
            return {
                "status": "bahaya",
                "matches": data["matches"]
            }
        else:
            return {"status": "aman"}
    else:
        return {
            "status": "error",
            "code": response.status_code,
            "message": response.text
        }

# ================================
# UI Streamlit
# ================================
st.set_page_config(page_title="Cek Domain Berbahaya", page_icon="🛡️", layout="centered")

st.title("🛡️ Cek Domain / URL Berbahaya")
st.write("Aplikasi ini menggunakan **Google Safe Browsing API** untuk mendeteksi situs berbahaya.")

# Input URL dari user
url_input = st.text_input("Masukkan URL atau domain:")

if st.button("Cek Sekarang"):
    if url_input.strip() == "":
        st.warning("⚠️ Silakan masukkan URL terlebih dahulu.")
    else:
        with st.spinner("Sedang mengecek..."):
            hasil = cek_domain_berbahaya(url_input.strip())

        if hasil["status"] == "aman":
            st.success(f"✅ Situs `{url_input}` aman.")
        elif hasil["status"] == "bahaya":
            st.error(f"⚠️ Situs `{url_input}` TERDETEKSI berbahaya!")
            for match in hasil["matches"]:
                st.write(f"**Jenis Ancaman:** {match['threatType']}")
        else:
            st.error(f"❌ Gagal menghubungi API (status {hasil['code']})")
            st.code(hasil["message"])
