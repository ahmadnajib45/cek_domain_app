import streamlit as st
import requests
import pandas as pd

# ================================
# Ambil API KEY dari secrets
# ================================
API_KEY = st.secrets["API_KEY"]
SAFE_BROWSING_URL = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={API_KEY}"

# ================================
# Fungsi cek domain
# ================================
def cek_domain_berbahaya(url):
    payload = {
        "client": {
            "clientId": "streamlit-checker",
            "clientVersion": "2.0"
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
            return {"status": "bahaya", "matches": data["matches"]}
        else:
            return {"status": "aman"}
    else:
        return {"status": "error", "code": response.status_code, "message": response.text}


# ================================
# UI Aplikasi Streamlit
# ================================
st.set_page_config(page_title="Cek Domain Berbahaya", page_icon="🛡️", layout="centered")

# Header
st.markdown("<h1 style='text-align:center;'>🛡️ Cek Domain / URL Berbahaya</h1>", unsafe_allow_html=True)
st.markdown("<p style='text-align:center;'>Aplikasi ini menggunakan <b>Google Safe Browsing API</b> untuk mendeteksi situs berbahaya secara real-time.</p>", unsafe_allow_html=True)
st.markdown("---")

# Input URL
url_input = st.text_input("🌐 Masukkan URL atau domain", placeholder="contoh: https://example.com")

# Tombol cek
if st.button("🔍 Cek Sekarang"):
    if url_input.strip() == "":
        st.warning("⚠️ Silakan masukkan URL terlebih dahulu.")
    else:
        with st.spinner("Sedang mengecek ke Google Safe Browsing..."):
            hasil = cek_domain_berbahaya(url_input.strip())

        if hasil["status"] == "aman":
            st.success(f"✅ Situs `{url_input}` aman ✅")
        elif hasil["status"] == "bahaya":
            st.error(f"⚠️ Situs `{url_input}` TERDETEKSI berbahaya!")
            # Buat tabel dari hasil
            table_data = [
                {
                    "Jenis Ancaman": match["threatType"],
                    "Platform": match["platformType"],
                    "URL": match["threat"]["url"]
                }
                for match in hasil["matches"]
            ]
            df = pd.DataFrame(table_data)
            st.table(df)
        else:
            st.error(f"❌ Gagal menghubungi API (status {hasil['code']})")
            st.code(hasil["message"])

# Footer
st.markdown("---")
st.markdown(
    "<p style='text-align:center; color:gray;'>🧠 Dibuat dengan ❤️ menggunakan <b>Streamlit</b> & Google Safe Browsing API</p>",
    unsafe_allow_html=True
)
