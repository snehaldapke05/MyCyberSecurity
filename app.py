
import streamlit as st
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

st.set_page_config(
    page_title="File Encryption Tool",
    page_icon="🔐"
)

def generate_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000
    )
    return kdf.derive(password.encode())

st.title("🔐 File Encryption & Decryption")
st.write("Secure your files using AES-GCM encryption.")

choice = st.radio(
    "Choose Operation",
    ["Encrypt File", "Decrypt File"]
)

uploaded_file = st.file_uploader("Upload your file")
password = st.text_input("Enter Password", type="password")

if st.button("Process File"):
    if uploaded_file is None or not password:
        st.warning("Please upload a file and enter password.")
    else:
        data = uploaded_file.getvalue()

        try:
            if choice == "Encrypt File":
                salt = os.urandom(16)
                nonce = os.urandom(12)
                key = generate_key(password, salt)
                encrypted = AESGCM(key).encrypt(nonce, data, None)

                output = salt + nonce + encrypted
                filename = uploaded_file.name + ".enc"

                st.success("File Encrypted Successfully! 🔒")

            else:
                if not uploaded_file.name.endswith(".enc"):
                    st.error("Please upload an .enc file.")
                    st.stop()

                salt = data[:16]
                nonce = data[16:28]
                encrypted = data[28:]

                key = generate_key(password, salt)
                output = AESGCM(key).decrypt(nonce, encrypted, None)

                filename = uploaded_file.name[:-4] + ".dec"

                st.success("File Decrypted Successfully! 🔓")

            st.download_button(
                "Download Your File",
                data=output,
                file_name=filename,
                mime="application/octet-stream"
            )

        except InvalidTag:
            st.error("Wrong password or damaged file!")

        except Exception:
            st.error("Something went wrong. Please check your file.")
