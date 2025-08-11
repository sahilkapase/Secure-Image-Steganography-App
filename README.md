# 🔒 Secure Image Steganography App

A modern, user-friendly Streamlit application for hiding encrypted messages inside images using LSB (Least Significant Bit) steganography and AES-256 encryption.

---

## 🚀 Features
- **AES-256 Encryption:** Strong encryption for your secret messages.
- **LSB Steganography:** Hide data in the least significant bits of image pixels.
- **Modern UI:** Beautiful, responsive Streamlit interface with dark mode.
- **Password Strength Meter:** Get instant feedback on your password security.
- **Capacity Estimator:** See how much data your image can hold before embedding.
- **Drag-and-Drop & File Upload:** Easy image selection.
- **Step-by-Step Workflow:** Clear instructions and progress at every step.
- **Copy-to-Clipboard:** Quickly copy your decrypted message.

---

## 🗂️ File Structure

```
project-root/
│
├── main.py           # Entry point for the Streamlit app
├── app_ui.py         # Streamlit UI and workflow
├── encryption.py     # AES-256 encryption/decryption logic
├── lsb.py            # LSB embedding and extraction logic
├── requirements.txt  # Python dependencies
└── README.md         # This file
```

---

## ⚡ Quick Start

1. **Clone the repository:**
   ```bash
   git clone <your-repo-url>
   cd <project-root>
   ```
2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
3. **Run the app:**
   ```bash
   python -m streamlit run main.py
   ```
4. **Open in your browser:**
   - Go to [http://localhost:8501](http://localhost:8501)

---

## 🛡️ How It Works

- **Encryption:**
  1. Your message is encrypted with AES-256 using your password.
  2. The encrypted bytes are embedded directly into the image’s LSBs.
  3. The app saves a new steganographic image for you to share.

- **Decryption:**
  1. The app extracts the encrypted bytes from the image’s LSBs.
  2. You enter the password to decrypt and reveal the original message.

---

## 🖼️ Supported Image Formats
- PNG (recommended)
- JPG / JPEG
- BMP

> **Note:** PNG is recommended for best results. Avoid re-saving images in lossy formats after embedding.

---

## 🧠 Best Practices
- Use high-resolution images for more capacity and better security.
- Choose a strong, unique password for each message.
- Never share your password with anyone you don’t trust.
- For sensitive messages, securely delete the original message after embedding.
- Always use the original stego image for decryption (do not edit or compress).

---

## 🛠️ Customization & Extending
- Add new embedding algorithms in `lsb.py`.
- Improve encryption or add digital signatures in `encryption.py`.
- Enhance the UI in `app_ui.py`.

---

## 📄 License
MIT License. See [LICENSE](LICENSE) for details.

---

## 🙏 Credits
- Built with [Streamlit](https://streamlit.io/), [Pillow](https://python-pillow.org/), and [PyCryptodome](https://www.pycryptodome.org/).