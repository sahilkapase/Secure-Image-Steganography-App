import streamlit as st
from PIL import Image
import tempfile
import base64
from encryption import encrypt_message, decrypt_message
from lsb import embed_data_lsb, extract_data_lsb
import os

def password_strength(password):
    import re
    score = 0
    if len(password) >= 8:
        score += 1
    if re.search(r"[A-Z]", password):
        score += 1
    if re.search(r"[a-z]", password):
        score += 1
    if re.search(r"[0-9]", password):
        score += 1
    if re.search(r"[^A-Za-z0-9]", password):
        score += 1
    if score <= 2:
        return score, "Weak"
    elif score == 3:
        return score, "Moderate"
    else:
        return score, "Strong"

def estimate_capacity(image):
    # Estimate how many bytes can be hidden in the image
    arr = image if isinstance(image, list) else (image if isinstance(image, tuple) else image)
    if hasattr(arr, 'size'):
        total_pixels = arr.size[0] * arr.size[1] * 3  # RGB
    else:
        total_pixels = 0
    # 1 bit per channel, 8 bits per byte, minus 32 bits for length
    return max((total_pixels - 32) // 8, 0)

def main():
    st.set_page_config(
        page_title="Secure Image Steganography",
        page_icon="🔒",
        layout="wide",
        initial_sidebar_state="expanded"
    )
    # Sidebar
    with st.sidebar:
        st.title("🔒 SteganoApp")
        st.markdown("""
        **Navigation**
        - Encrypt & Hide
        - Decrypt & Extract
        - About
        """)
        st.markdown("---")
        st.info("Built with Streamlit, AES-256, and LSB steganography.")
        st.markdown("<small>By Your Name</small>", unsafe_allow_html=True)
        st.markdown("---")
        st.markdown("**Theme:**")
        dark_mode = st.checkbox("🌙 Dark Mode", value=False)
        if dark_mode:
            st.markdown(
                """
                <style>
                body, .stApp { background-color: #181818 !important; color: #f0f0f0 !important; }
                .stButton>button { background-color: #222 !important; color: #fff !important; }
                .stTextInput>div>input { background-color: #222 !important; color: #fff !important; }
                .stTextArea>div>textarea { background-color: #222 !important; color: #fff !important; }
                </style>
                """,
                unsafe_allow_html=True
            )
    st.title("🔒 Secure Image Steganography")
    st.markdown("""
        <div style='margin-bottom: 1.5em;'>
        <span style='font-size:1.2em;'>Hide encrypted messages inside images using LSB steganography and AES-256 encryption.</span>
        </div>
    """, unsafe_allow_html=True)
    tab1, tab2, tab3 = st.tabs([
        "🛡️ Encrypt & Hide",
        "🔓 Decrypt & Extract",
        "ℹ️ About"
    ])
    with tab1:
        st.header("🛡️ Encrypt and Hide Message")
        st.markdown("<div style='margin-bottom:1em;'>Step 1: Upload a cover image (PNG recommended)</div>", unsafe_allow_html=True)
        cover_file = st.file_uploader(
            "Upload Cover Image",
            type=["png", "jpg", "jpeg", "bmp"],
            key="cover_uploader",
            help="Choose a high-resolution image for best results."
        )
        if cover_file is not None:
            cover_image = Image.open(cover_file).convert("RGB")
            st.image(cover_image, caption="Cover Image", use_column_width=True)
            capacity = estimate_capacity(cover_image)
            st.info(f"🧮 Estimated capacity: {capacity:,} bytes (~{capacity//4:,} words)")
            st.markdown("<div style='margin-bottom:1em;'>Step 2: Enter your secret message and password</div>", unsafe_allow_html=True)
            message = st.text_area(
                "Enter your secret message",
                height=150,
                help="This message will be encrypted and hidden in the image."
            )
            col1, col2, col3 = st.columns([3, 1, 1])
            with col1:
                password = st.text_input(
                    "Enter encryption password",
                    type="password",
                    help="Use a strong password for best security."
                )
            with col2:
                show_password = st.checkbox("Show password")
                if show_password:
                    st.text(password)
            with col3:
                if password:
                    score, label = password_strength(password)
                    st.markdown(f"**Strength:** {label}")
                    st.progress(score/5)
            st.markdown("<div style='margin-bottom:1em;'>Step 3: Encrypt and hide your message</div>", unsafe_allow_html=True)
            encrypt_clicked = st.button("🔒 Encrypt and Hide Message", key="encrypt_button")
            clear_clicked = st.button("🧹 Clear All", key="clear_button")
            if clear_clicked:
                st.experimental_rerun()
            if encrypt_clicked:
                if message and password:
                    if len(message.encode('utf-8')) > capacity:
                        st.error(f"Message too large for this image! Reduce message size or use a larger image.")
                    else:
                        with st.spinner("Encrypting and hiding message..."):
                            encrypted_data = encrypt_message(message, password)
                            if encrypted_data is None:
                                st.error("Message encryption failed")
                            else:
                                try:
                                    stego_image = embed_data_lsb(cover_image, encrypted_data)
                                    with tempfile.NamedTemporaryFile(suffix='.png', delete=False) as stego_file:
                                        stego_image.save(stego_file.name, format="PNG")
                                        stego_filename = stego_file.name
                                    st.success("✅ Message successfully encrypted and hidden!")
                                    st.image(stego_image, caption="Steganographic Image", use_column_width=True)
                                    with open(stego_filename, "rb") as file:
                                        stego_bytes = file.read()
                                        stego_b64 = base64.b64encode(stego_bytes).decode()
                                        stego_href = f'<a href="data:image/png;base64,{stego_b64}" download="stego_image.png">Download Steganographic Image</a>'
                                        st.markdown(stego_href, unsafe_allow_html=True)
                                    os.unlink(stego_filename)
                                except Exception as e:
                                    st.error(f"Error embedding data: {str(e)}")
                else:
                    st.error("Please enter both a message and a password.")
    with tab2:
        st.header("🔓 Decrypt and Extract Message")
        st.markdown("<div style='margin-bottom:1em;'>Step 1: Upload the steganographic image</div>", unsafe_allow_html=True)
        stego_file = st.file_uploader("Upload Steganographic Image", type=["png", "jpg", "jpeg", "bmp"], key="stego_uploader")
        if stego_file is not None:
            stego_image = Image.open(stego_file).convert("RGB")
            st.image(stego_image, caption="Steganographic Image", use_column_width=True)
            st.markdown("<div style='margin-bottom:1em;'>Step 2: Enter the password used for encryption</div>", unsafe_allow_html=True)
            password = st.text_input("Enter decryption password", type="password", key="decrypt_password")
            if st.button("🔓 Extract and Decrypt Message", key="decrypt_button"):
                if password:
                    with st.spinner("Extracting and decrypting message..."):
                        try:
                            encrypted_data = extract_data_lsb(stego_image)
                            decrypted_message = decrypt_message(encrypted_data, password)
                            if decrypted_message:
                                st.success("✅ Message successfully extracted and decrypted!")
                                st.subheader("Decrypted Message:")
                                st.text_area("", value=decrypted_message, height=150, key="decrypted_msg", disabled=True)
                                if st.button("📋 Copy to Clipboard", key="copy_button"):
                                    st.write("Message copied to clipboard!")
                            else:
                                st.error("Failed to extract and decrypt message. Please check your password.")
                        except Exception as e:
                            st.error(f"Error extracting or decrypting: {str(e)}")
                else:
                    st.error("Please enter a decryption password.")
    with tab3:
        st.header("ℹ️ About This Application")
        st.markdown("""
        ## Secure Image Steganography
        This application allows you to securely hide encrypted messages inside images using LSB steganography and AES-256 encryption.
        ### Features:
        - **AES-256 Encryption**: Messages are encrypted with strong AES-256 encryption
        - **LSB Steganography**: The encrypted data is embedded in the least significant bits of image pixels
        - **User-Friendly Interface**: Streamlit-based interface for easy operation
        - **Capacity Estimator**: See how much data your image can hold
        - **Dark Mode**: Toggle for a comfortable viewing experience
        ### Best Practices:
        - Use high-resolution images for better embedding
        - Keep your encryption password secure
        - For sensitive messages, securely delete the original message after encryption
        """)

if __name__ == "__main__":
    main() 