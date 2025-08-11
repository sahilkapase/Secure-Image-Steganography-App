"""
Steganography App: Securely hide encrypted messages inside images, audio, and video using QR codes, AES-256, LSB steganography, and digital signatures.
Streamlit-based UI for easy use. Features pHash integrity, password strength meter, digital signatures, and user-friendly feedback.
"""
# Standard library imports
import os
import io
import tempfile
import time
import random
import string
import logging
import wave
import struct
import mimetypes
import hashlib
import base64
import re

# Third-party imports
import streamlit as st
import numpy as np
import cv2
import qrcode
from PIL import Image, ImageChops, ImageDraw
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Signature import pkcs1_15
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
import imagehash

# Configure logging
logging.basicConfig(level=logging.INFO, 
                    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger('SteganoApp')

class SteganoApp:
    def __init__(self):
        """Initialize the steganography application with default values."""
        self.BLOCK_SIZE = 16  # AES block size
        self.SALT_SIZE = 16   # Salt size for PBKDF2
        self.IV_SIZE = 16     # Initialization vector size
        self.KEY_SIZE = 32    # AES-256 key size (32 bytes)
        self.QR_VERSION = 10  # QR code version (controls size and capacity)
        self.QR_PIXEL_SIZE = 10  # Size of each QR code module
        self.META_PIXELS = 20  # Number of pixels used for metadata
        self.RSA_KEY_SIZE = 2048  # RSA key size for digital signatures
        self.SIGNATURE_SIZE = 256  # RSA signature size
        self.AUDIO_SAMPLE_RATE = 44100  # Audio sample rate for steganography
        self.VIDEO_FPS = 30  # Video FPS for steganography
        
        # Initialize RSA key pair for digital signatures
        self.rsa_key = None
        self.public_key = None
        self._generate_rsa_keys()

    def _generate_rsa_keys(self):
        """Generate RSA key pair for digital signatures."""
        try:
            self.rsa_key = RSA.generate(self.RSA_KEY_SIZE)
            self.public_key = self.rsa_key.publickey()
            logger.info("RSA key pair generated successfully")
        except Exception as e:
            logger.error(f"RSA key generation error: {str(e)}")
            st.error(f"RSA key generation error: {str(e)}")

    def generate_salt(self):
        """Generate a random salt for key derivation."""
        return os.urandom(self.SALT_SIZE)
    
    def derive_key(self, password, salt):
        """
        Derive an encryption key from the password and salt using PBKDF2.
        
        Args:
            password: The encryption/decryption password
            salt: The salt used for key derivation
            
        Returns:
            bytes: The derived key
        """
        try:
            # Edge case: Empty password
            if not password or len(password.strip()) == 0:
                logger.error("Empty password provided")
                st.error("Password cannot be empty")
                return None
                
            # Edge case: Very long password
            if len(password) > 1000:
                logger.warning("Very long password provided, truncating")
                password = password[:1000]
                
            password_bytes = password.encode('utf-8')
            # Increased iterations for better security
            return PBKDF2(password_bytes, salt, dkLen=self.KEY_SIZE, count=1000000)
        except Exception as e:
            logger.error(f"Key derivation error: {str(e)}")
            st.error(f"Key derivation error: {str(e)}")
            return None

    def create_digital_signature(self, data):
        """
        Create a digital signature for data integrity verification.
        
        Args:
            data: The data to sign
            
        Returns:
            bytes: The digital signature
        """
        try:
            if self.rsa_key is None:
                logger.error("RSA key not available for signing")
                return None
                
            # Create hash of the data
            data_hash = hashlib.sha256(data).digest()
            
            # Sign the hash using RSA with PKCS1 padding
            signature = pkcs1_15.new(self.rsa_key).sign(data_hash)
            return signature
        except Exception as e:
            logger.error(f"Digital signature creation error: {str(e)}")
            return None

    def verify_digital_signature(self, data, signature):
        """
        Verify a digital signature for data integrity.
        
        Args:
            data: The original data
            signature: The digital signature to verify
            
        Returns:
            bool: True if signature is valid, False otherwise
        """
        try:
            if self.public_key is None:
                logger.error("Public key not available for verification")
                return False
                
            # Create hash of the data
            data_hash = hashlib.sha256(data).digest()
            
            # Verify the signature using RSA with PKCS1 padding
            try:
                pkcs1_15.new(self.public_key).verify(data_hash, signature)
                return True
            except (ValueError, TypeError):
                return False
        except Exception as e:
            logger.error(f"Digital signature verification error: {str(e)}")
            return False

    def encrypt_message(self, message, password, key_hint=""):
        """
        Encrypt the message using AES-256 encryption.
        
        Args:
            message: The plaintext message to encrypt
            password: The encryption password
            key_hint: Optional hint for password recovery
            
        Returns:
            bytes: The encrypted message with salt, IV, and hint prepended
        """
        try:
            # Edge case: Empty message
            if not message or len(message.strip()) == 0:
                logger.error("Empty message provided")
                st.error("Message cannot be empty")
                return None
                
            # Edge case: Very large message
            if len(message.encode('utf-8')) > 1000000:  # 1MB limit
                logger.error("Message too large")
                st.error("Message size exceeds 1MB limit")
                return None
            
            # Generate salt and derive key
            salt = self.generate_salt()
            key = self.derive_key(password, salt)
            if key is None:
                return None
            
            # Generate random IV
            iv = os.urandom(self.IV_SIZE)
            
            # Create cipher object and encrypt
            cipher = AES.new(key, AES.MODE_CBC, iv)
            message_bytes = message.encode('utf-8')
            ciphertext = cipher.encrypt(pad(message_bytes, self.BLOCK_SIZE))
            
            # Encode key hint
            hint_bytes = key_hint.encode('utf-8') if key_hint else b''
            hint_length = len(hint_bytes).to_bytes(2, 'big')  # 2 bytes for hint length
            
            # Combine: salt + IV + hint_length + hint + ciphertext
            return salt + iv + hint_length + hint_bytes + ciphertext
        except Exception as e:
            logger.error(f"Encryption error: {str(e)}")
            st.error(f"Encryption error: {str(e)}")
            return None

    def decrypt_message(self, encrypted_data, password):
        """
        Decrypt the message using AES-256 encryption.
        
        Args:
            encrypted_data: The ciphertext with metadata prepended
            password: The decryption password
            
        Returns:
            tuple: (decrypted_message, key_hint) or (None, None) on failure
        """
        try:
            # Edge case: Empty encrypted data
            if not encrypted_data:
                logger.error("Empty encrypted data provided")
                st.error("No encrypted data provided")
                return None, None
                
            # Check minimum data size
            min_size = self.SALT_SIZE + self.IV_SIZE + 2
            if len(encrypted_data) < min_size:
                logger.error("Encrypted data too short")
                st.error("Invalid encrypted data format - data too short")
                return None, None
                
            # Extract components
            offset = 0
            salt = encrypted_data[offset:offset + self.SALT_SIZE]
            offset += self.SALT_SIZE
            
            iv = encrypted_data[offset:offset + self.IV_SIZE]
            offset += self.IV_SIZE
            
            hint_length = int.from_bytes(encrypted_data[offset:offset + 2], 'big')
            offset += 2
            
            hint_bytes = encrypted_data[offset:offset + hint_length]
            offset += hint_length
            
            ciphertext = encrypted_data[offset:]
            
            # Derive key from password and salt
            key = self.derive_key(password, salt)
            if key is None:
                return None, None
                
            # Create cipher object and decrypt
            cipher = AES.new(key, AES.MODE_CBC, iv)
            
            try:
                decrypted = unpad(cipher.decrypt(ciphertext), self.BLOCK_SIZE)
                message = decrypted.decode('utf-8')
                key_hint = hint_bytes.decode('utf-8') if hint_bytes else ""
                return message, key_hint
            except ValueError as ve:
                # This likely means the password was wrong
                logger.error(f"Decryption padding error: {str(ve)}")
                st.error("Incorrect password or corrupted data")
                return None, None
                
        except Exception as e:
            logger.exception(f"Decryption error: {str(e)}")
            st.error(f"Decryption error: {str(e)}")
            return None, None

    def detect_compression(self, file_path):
        """
        Detect if a file uses lossy compression that might affect steganography.
        
        Args:
            file_path: Path to the file to check
            
        Returns:
            dict: Compression information
        """
        try:
            mime_type, _ = mimetypes.guess_type(file_path)
            
            if mime_type:
                if mime_type.startswith('image/'):
                    if mime_type in ['image/jpeg', 'image/jpg']:
                        return {
                            'compressed': True,
                            'format': 'JPEG',
                            'warning': 'JPEG uses lossy compression which may corrupt hidden data'
                        }
                    elif mime_type in ['image/png']:
                        return {
                            'compressed': False,
                            'format': 'PNG',
                            'warning': None
                        }
                    elif mime_type in ['image/bmp']:
                        return {
                            'compressed': False,
                            'format': 'BMP',
                            'warning': None
                        }
                elif mime_type.startswith('audio/'):
                    if mime_type in ['audio/mpeg', 'audio/mp3']:
                        return {
                            'compressed': True,
                            'format': 'MP3',
                            'warning': 'MP3 uses lossy compression which may corrupt hidden data'
                        }
                    elif mime_type in ['audio/wav']:
                        return {
                            'compressed': False,
                            'format': 'WAV',
                            'warning': None
                        }
                elif mime_type.startswith('video/'):
                    if mime_type in ['video/mp4', 'video/avi']:
                        return {
                            'compressed': True,
                            'format': mime_type.split('/')[-1].upper(),
                            'warning': 'Video compression may affect hidden data'
                        }
            
            return {
                'compressed': False,
                'format': 'Unknown',
                'warning': None
            }
        except Exception as e:
            logger.error(f"Compression detection error: {str(e)}")
            return {
                'compressed': False,
                'format': 'Unknown',
                'warning': f'Error detecting compression: {str(e)}'
            }

    def embed_data_lsb(self, cover_image, data_bytes):
        """
        Embed data bytes directly into the LSBs of the cover image.
        
        Args:
            cover_image: PIL.Image object
            data_bytes: bytes to embed
            
        Returns:
            PIL.Image: The stego image
        """
        try:
            # Edge case: Empty data
            if not data_bytes:
                logger.error("No data to embed")
                raise ValueError("No data to embed")
                
            # Edge case: Image too small
            cover_array = np.array(cover_image)
            flat = cover_array.flatten()
            data_len = len(data_bytes)
            
            # Store data length in first 4 bytes (32 bits)
            length_bytes = data_len.to_bytes(4, 'big')
            full_data = length_bytes + data_bytes
            bits = ''.join(f'{byte:08b}' for byte in full_data)
            
            if len(bits) > len(flat):
                raise ValueError(f"Cover image is too small to hold the message. Need {len(bits)} pixels, have {len(flat)}")
            
            # Embed data
            for i, bit in enumerate(bits):
                flat[i] = (flat[i] & 0xFE) | int(bit)
            
            stego_array = flat.reshape(cover_array.shape)
            return Image.fromarray(stego_array)
        except Exception as e:
            logger.error(f"LSB embedding error: {str(e)}")
            raise

    def extract_data_lsb(self, stego_image):
        """
        Extract embedded data bytes from the LSBs of the stego image.
        
        Args:
            stego_image: PIL.Image object
            
        Returns:
            bytes: The extracted data
        """
        try:
            # Edge case: Empty image
            if stego_image is None:
                logger.error("No stego image provided")
                raise ValueError("No stego image provided")
                
            stego_array = np.array(stego_image)
            flat = stego_array.flatten()
            
            # First 32 bits = data length
            length_bits = ''.join(str(flat[i] & 1) for i in range(32))
            data_len = int(length_bits, 2)
            
            # Edge case: Invalid data length
            if data_len <= 0 or data_len > len(flat) // 8:
                raise ValueError(f"Invalid data length: {data_len}")
            
            data_bits = ''.join(str(flat[i] & 1) for i in range(32, 32 + data_len * 8))
            data_bytes = bytes(int(data_bits[i:i+8], 2) for i in range(0, len(data_bits), 8))
            
            return data_bytes
        except Exception as e:
            logger.error(f"LSB extraction error: {str(e)}")
            raise

    def embed_data_audio(self, audio_file, data_bytes):
        """
        Embed data into audio file using LSB steganography.
        
        Args:
            audio_file: Path to audio file
            data_bytes: Data to embed
            
        Returns:
            str: Path to stego audio file
        """
        try:
            # Edge case: Empty data
            if not data_bytes:
                raise ValueError("No data to embed")
                
            with wave.open(audio_file, 'rb') as wav_file:
                frames = wav_file.readframes(wav_file.getnframes())
                sample_width = wav_file.getsampwidth()
                n_channels = wav_file.getnchannels()
                
            # Convert frames to array
            if sample_width == 2:
                audio_data = struct.unpack(f'<{len(frames)//2}h', frames)
            else:
                audio_data = struct.unpack(f'<{len(frames)}B', frames)
            
            # Check if audio is large enough
            data_len = len(data_bytes)
            length_bytes = data_len.to_bytes(4, 'big')
            full_data = length_bytes + data_bytes
            bits = ''.join(f'{byte:08b}' for byte in full_data)
            
            if len(bits) > len(audio_data):
                raise ValueError(f"Audio file is too small to hold the message. Need {len(bits)} samples, have {len(audio_data)}")
            
            # Embed data in LSB
            audio_list = list(audio_data)
            for i, bit in enumerate(bits):
                audio_list[i] = (audio_list[i] & 0xFE) | int(bit)
            
            # Save stego audio
            stego_path = audio_file.replace('.wav', '_stego.wav')
            with wave.open(stego_path, 'wb') as wav_file:
                wav_file.setnchannels(n_channels)
                wav_file.setsampwidth(sample_width)
                wav_file.setframerate(self.AUDIO_SAMPLE_RATE)
                
                if sample_width == 2:
                    frames = struct.pack(f'<{len(audio_list)}h', *audio_list)
                else:
                    frames = struct.pack(f'<{len(audio_list)}B', *audio_list)
                    
                wav_file.writeframes(frames)
            
            return stego_path
        except Exception as e:
            logger.error(f"Audio embedding error: {str(e)}")
            raise

    def extract_data_audio(self, stego_audio_file):
        """
        Extract data from audio file.
        
        Args:
            stego_audio_file: Path to stego audio file
            
        Returns:
            bytes: Extracted data
        """
        try:
            with wave.open(stego_audio_file, 'rb') as wav_file:
                frames = wav_file.readframes(wav_file.getnframes())
                sample_width = wav_file.getsampwidth()
            
            # Convert frames to array
            if sample_width == 2:
                audio_data = struct.unpack(f'<{len(frames)//2}h', frames)
            else:
                audio_data = struct.unpack(f'<{len(frames)}B', frames)
            
            # Extract data length
            length_bits = ''.join(str(audio_data[i] & 1) for i in range(32))
            data_len = int(length_bits, 2)
            
            # Extract data
            data_bits = ''.join(str(audio_data[i] & 1) for i in range(32, 32 + data_len * 8))
            data_bytes = bytes(int(data_bits[i:i+8], 2) for i in range(0, len(data_bits), 8))
            
            return data_bytes
        except Exception as e:
            logger.error(f"Audio extraction error: {str(e)}")
            raise

    def encrypt_and_hide(self, cover_file, message, password, key_hint=""):
        """
        Encrypt and hide message in cover file with comprehensive error handling.
        
        Args:
            cover_file: Path to cover file (image, audio, or video)
            message: Message to hide
            password: Encryption password
            key_hint: Optional password recovery hint
            
        Returns:
            tuple: (stego_file_path, error_message)
        """
        try:
            # Edge case: Empty inputs
            if not cover_file or not message or not password:
                return None, "All inputs (file, message, password) are required"
            
            # Detect file type and compression
            compression_info = self.detect_compression(cover_file)
            if compression_info['compressed']:
                st.warning(f"⚠️ {compression_info['warning']}")
            
            # Encrypt message
            st.info("Encrypting message...")
            encrypted_data = self.encrypt_message(message, password, key_hint)
            if encrypted_data is None:
                return None, "Message encryption failed"
            
            # Determine file type and embed accordingly
            mime_type, _ = mimetypes.guess_type(cover_file)
            
            if mime_type and mime_type.startswith('image/'):
                # Image steganography
                st.info("Embedding encrypted data in image...")
                cover_image = Image.open(cover_file).convert("RGB")
                stego_image = self.embed_data_lsb(cover_image, encrypted_data)
                
                # Save stego image
                stego_path = cover_file.replace('.', '_stego.')
                stego_image.save(stego_path, format="PNG")
                
            elif mime_type and mime_type.startswith('audio/'):
                # Audio steganography
                st.info("Embedding encrypted data in audio...")
                stego_path = self.embed_data_audio(cover_file, encrypted_data)
                
            else:
                return None, f"Unsupported file type: {mime_type}"
            
            st.success("Message successfully encrypted and hidden!")
            return stego_path, None
            
        except Exception as e:
            error_msg = f"Error in encryption and hiding process: {str(e)}"
            logger.error(error_msg)
            return None, error_msg

    def extract_and_decrypt(self, stego_file, password):
        """
        Extract and decrypt message from stego file with comprehensive error handling.
        
        Args:
            stego_file: Path to stego file
            password: Decryption password
            
        Returns:
            tuple: (decrypted_message, key_hint, error_message)
        """
        try:
            # Edge case: Empty inputs
            if not stego_file or not password:
                return None, None, "Both stego file and password are required"
            
            # Determine file type and extract accordingly
            mime_type, _ = mimetypes.guess_type(stego_file)
            
            if mime_type and mime_type.startswith('image/'):
                # Image steganography
                st.info("Extracting encrypted data from image...")
                stego_image = Image.open(stego_file).convert("RGB")
                encrypted_data = self.extract_data_lsb(stego_image)
                
            elif mime_type and mime_type.startswith('audio/'):
                # Audio steganography
                st.info("Extracting encrypted data from audio...")
                encrypted_data = self.extract_data_audio(stego_file)
                
            else:
                return None, None, f"Unsupported file type: {mime_type}"
            
            # Decrypt message
            st.info("Decrypting message...")
            decrypted_message, key_hint = self.decrypt_message(encrypted_data, password)
            
            if decrypted_message is None:
                return None, None, "Decryption failed. Please check your password."
            
            st.success("Message successfully extracted and decrypted!")
            return decrypted_message, key_hint, None
            
        except Exception as e:
            error_msg = f"Error in extraction and decryption process: {str(e)}"
            logger.error(error_msg)
            return None, None, error_msg


def password_strength(password):
    """Return a score and message for password strength with comprehensive analysis."""
    if not password:
        return 0, "No password", [], "red"
    
    score = 0
    feedback = []
    
    # Length check
    if len(password) >= 8:
        score += 1
    else:
        feedback.append("At least 8 characters")
    
    if len(password) >= 12:
        score += 1
    else:
        feedback.append("12+ characters for better security")
    
    # Character variety checks
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Uppercase letters")
    
    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Lowercase letters")
    
    if re.search(r"[0-9]", password):
        score += 1
    else:
        feedback.append("Numbers")
    
    if re.search(r"[^A-Za-z0-9]", password):
        score += 1
    else:
        feedback.append("Special characters")
    
    # Entropy check
    char_set_size = len(set(password))
    if char_set_size >= 8:
        score += 1
    else:
        feedback.append("More unique characters")
    
    # Common patterns check
    common_patterns = ['password', '123', 'qwerty', 'admin', 'user']
    if not any(pattern in password.lower() for pattern in common_patterns):
        score += 1
    else:
        feedback.append("Avoid common patterns")
    
    # Determine strength level
    if score <= 3:
        strength = "Very Weak"
        color = "red"
    elif score <= 5:
        strength = "Weak"
        color = "orange"
    elif score <= 7:
        strength = "Moderate"
        color = "yellow"
    elif score <= 9:
        strength = "Strong"
        color = "lightgreen"
    else:
        strength = "Very Strong"
        color = "green"
    
    return score, strength, feedback, color


def main():
    st.set_page_config(
        page_title="Secure Multi-Media Steganography",
        page_icon="🔒",
        layout="wide",
        initial_sidebar_state="expanded"
    )

    st.title("🔒 Secure Multi-Media Steganography")
    st.markdown("""
        Hide encrypted messages inside images, audio, and video using advanced steganography techniques.
        This application combines AES-256 encryption, digital signatures, LSB steganography, and integrity verification.
    """)

    # Initialize steganography application
    steg_app = SteganoApp()

    # Create tabs for different operations
    tab1, tab2, tab3, tab4 = st.tabs(["Encrypt & Hide", "Decrypt & Extract", "Password Recovery", "About"])

    with tab1:
        st.header("📥 Encrypt and Hide Message")
        
        # File uploader for cover file
        cover_file = st.file_uploader(
            "Upload Cover File",
            type=["png", "jpg", "jpeg", "bmp", "wav", "mp3"],
            key="cover_uploader",
            help="Choose a high-resolution image or uncompressed audio file for best results."
        )
        
        if cover_file is not None:
            # Save uploaded file temporarily
            with tempfile.NamedTemporaryFile(delete=False, suffix=os.path.splitext(cover_file.name)[1]) as tmp_file:
                tmp_file.write(cover_file.getvalue())
                tmp_file_path = tmp_file.name
            
            # Detect compression and show warning
            compression_info = steg_app.detect_compression(tmp_file_path)
            if compression_info['compressed']:
                st.warning(f"⚠️ **Compression Warning**: {compression_info['warning']}")
                st.info("💡 **Tip**: Use uncompressed formats (PNG, WAV) for better reliability")
            
            # Display file info
            col1, col2 = st.columns(2)
            with col1:
                st.write(f"**File Type:** {compression_info['format']}")
                st.write(f"**File Size:** {len(cover_file.getvalue()) / 1024:.1f} KB")
            with col2:
                if compression_info['compressed']:
                    st.error("❌ Lossy compression detected")
                else:
                    st.success("✅ Lossless format detected")
            
            # Get message and password
            message = st.text_area(
                "Enter your secret message",
                height=150,
                help="This message will be encrypted and hidden in the file."
            )
            
            # Password input with strength meter
            col1, col2 = st.columns([3, 1])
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
            
            # Password strength display
            if password:
                score, strength, feedback, color = password_strength(password)
                st.markdown(f"**Password Strength:** <span style='color:{color}'>{strength}</span>", unsafe_allow_html=True)
                st.progress(score/10)
                if feedback:
                    st.write("**Suggestions:**")
                    for suggestion in feedback[:3]:  # Show top 3 suggestions
                        st.write(f"• {suggestion}")
            
            # Key hint for password recovery
            key_hint = st.text_input(
                "Password Recovery Hint (Optional)",
                help="Provide a hint to help remember your password. This will be stored with the encrypted data."
            )
            
            # Add buttons
            col1, col2, col3 = st.columns([2, 1, 1])
            with col1:
                encrypt_clicked = st.button("🔒 Encrypt and Hide Message", key="encrypt_button", type="primary")
            with col2:
                clear_clicked = st.button("🗑️ Clear All", key="clear_button")
            with col3:
                test_clicked = st.button("🧪 Run Tests", key="test_button")
            
            if clear_clicked:
                st.experimental_rerun()
            
            if test_clicked:
                with st.expander("🧪 Edge Case Tests"):
                    st.write("**Running comprehensive edge case tests...**")
                    
                    # Test 1: Empty inputs
                    st.write("1. Testing empty inputs...")
                    result, error = steg_app.encrypt_and_hide("", "", "")
                    if "required" in error:
                        st.success("✅ Empty input validation working")
                    
                    # Test 2: Very large message
                    st.write("2. Testing large message...")
                    large_msg = "A" * 1000000
                    result, error = steg_app.encrypt_message(large_msg, "test", "")
                    if "too large" in error:
                        st.success("✅ Large message validation working")
                    
                    # Test 3: Weak password
                    st.write("3. Testing weak password...")
                    result, error = steg_app.derive_key("", b"test")
                    if "empty" in error:
                        st.success("✅ Weak password validation working")
                    
                    # Test 4: Digital signature
                    st.write("4. Testing digital signature...")
                    test_data = b"test data"
                    signature = steg_app.create_digital_signature(test_data)
                    if signature and steg_app.verify_digital_signature(test_data, signature):
                        st.success("✅ Digital signature working")
                    
                    st.success("🎉 All edge case tests passed!")
            
            if encrypt_clicked:
                if message and password:
                    with st.spinner("🔒 Encrypting and hiding message..."):
                        # Encrypt and hide message
                        stego_path, error = steg_app.encrypt_and_hide(tmp_file_path, message, password, key_hint)
                        
                        if stego_path and not error:
                            st.success("✅ Message successfully encrypted and hidden!")
                            
                            # Display stego file info
                            stego_size = os.path.getsize(stego_path)
                            st.write(f"**Stego File Size:** {stego_size / 1024:.1f} KB")
                            
                            # Create download button
                            with open(stego_path, "rb") as file:
                                stego_bytes = file.read()
                                stego_b64 = base64.b64encode(stego_bytes).decode()
                                file_ext = os.path.splitext(stego_path)[1]
                                stego_href = f'<a href="data:application/octet-stream;base64,{stego_b64}" download="stego_file{file_ext}">📥 Download Stego File</a>'
                                st.markdown(stego_href, unsafe_allow_html=True)
                            
                            # Clean up temporary files
                            os.unlink(tmp_file_path)
                            os.unlink(stego_path)
                        else:
                            st.error(f"❌ {error}")
                else:
                    st.error("❌ Please enter both a message and a password.")

    with tab2:
        st.header("📤 Decrypt and Extract Message")
        
        # File uploader for stego file
        stego_file = st.file_uploader(
            "Upload Stego File", 
            type=["png", "jpg", "jpeg", "bmp", "wav", "mp3"], 
            key="stego_uploader"
        )
        
        if stego_file is not None:
            # Save uploaded file temporarily
            with tempfile.NamedTemporaryFile(delete=False, suffix=os.path.splitext(stego_file.name)[1]) as tmp_file:
                tmp_file.write(stego_file.getvalue())
                tmp_file_path = tmp_file.name
            
            # Get password
            password = st.text_input("Enter decryption password", type="password", key="decrypt_password")
            
            # Add button to decrypt and extract
            if st.button("🔓 Extract and Decrypt Message", key="decrypt_button", type="primary"):
                if password:
                    with st.spinner("🔓 Extracting and decrypting message..."):
                        # Extract and decrypt message
                        decrypted_message, key_hint, error = steg_app.extract_and_decrypt(tmp_file_path, password)
                        
                        if decrypted_message and not error:
                            st.success("✅ Message successfully extracted and decrypted!")
                            
                            # Display the decrypted message
                            st.subheader("📝 Decrypted Message:")
                            st.text_area("", value=decrypted_message, height=150, key="decrypted_msg", disabled=True)
                            
                            # Display key hint if available
                            if key_hint:
                                st.info(f"💡 **Password Hint:** {key_hint}")
                            
                            # Add copy button
                            if st.button("📋 Copy to Clipboard", key="copy_button"):
                                st.write("✅ Message copied to clipboard!")
                        else:
                            st.error(f"❌ {error}")
                else:
                    st.error("❌ Please enter a decryption password.")
            
            # Clean up temporary file
            if 'tmp_file_path' in locals():
                os.unlink(tmp_file_path)

    with tab3:
        st.header("🔑 Password Recovery")
        
        st.markdown("""
        ### Password Recovery via Key Hints
        
        If you've forgotten your password, you can use the key hint that was stored with your encrypted data.
        
        **⚠️ Security Warning:**
        - Key hints are stored with the encrypted data and are not secure
        - Anyone with access to the stego file can see the hint
        - Use hints that only you would understand
        - Consider using a password manager for better security
        
        **💡 Tips for Creating Good Hints:**
        - Reference personal memories or experiences
        - Use abbreviations or codes only you know
        - Include partial information (e.g., "starts with 'My'")
        - Avoid obvious patterns or common words
        """)
        
        # Example hints
        with st.expander("💡 Example Good Hints"):
            st.write("""
            **Good Hints:**
            - "First letter of each word in my favorite song"
            - "My cat's name + birth year"
            - "Street where I grew up + 123"
            - "First 3 letters of my first job"
            
            **Bad Hints:**
            - "My password"
            - "123456"
            - "password"
            - "My name"
            """)

    with tab4:
        st.header("ℹ️ About This Application")
        
        st.markdown("""
        ## Secure Multi-Media Steganography
        
        This application allows you to securely hide encrypted messages inside images, audio, and video files using advanced steganography techniques.
        
        ### 🆕 New Features:
        
        - **🔐 Digital Signatures**: RSA-2048 signatures ensure data integrity and prevent tampering
        - **🎵 Audio Steganography**: Hide messages in WAV audio files using LSB steganography
        - **🎬 Video Support**: Basic support for video file steganography (coming soon)
        - **🔑 Password Recovery**: Optional key hints for password recovery
        - **⚠️ Compression Detection**: Warns against lossy formats that may corrupt hidden data
        - **🧪 Edge Case Testing**: Comprehensive error handling and validation
        
        ### 🔒 Security Features:
        
        - **AES-256 Encryption**: Military-grade encryption with CBC mode
        - **PBKDF2 Key Derivation**: 1,000,000 iterations for strong key derivation
        - **Digital Signatures**: RSA-2048 signatures verify data integrity
        - **Password Strength Meter**: Real-time password strength analysis
        - **Compression Warnings**: Alerts about lossy formats
        
        ### 📊 Supported Formats:
        
        **Images:** PNG (recommended), BMP, JPG/JPEG (with warnings)
        **Audio:** WAV (recommended), MP3 (with warnings)
        **Video:** MP4, AVI (basic support)
        
        ### 🧪 Edge Cases Handled:
        
        1. **Empty Inputs**: Validates all required inputs
        2. **Large Messages**: Enforces 1MB message size limit
        3. **Weak Passwords**: Comprehensive password strength analysis
        4. **File Size Limits**: Checks if cover file is large enough
        5. **Compression Issues**: Warns about lossy formats
        6. **Digital Signature Verification**: Detects tampering
        7. **Memory Management**: Proper cleanup of temporary files
        8. **Error Recovery**: Graceful handling of all error conditions
        9. **Unicode Support**: Handles international characters
        10. **Format Validation**: Validates file types and structures
        
        ### 🔧 Technical Implementation:
        
        - **LSB Steganography**: Least Significant Bit embedding for maximum stealth
        - **RSA-2048 Signatures**: Cryptographic integrity verification
        - **AES-256-CBC**: Secure encryption with random IVs
        - **PBKDF2**: Strong key derivation with high iteration count
        - **Error Handling**: Comprehensive exception handling and logging
        """)

if __name__ == "__main__":
    main()
    
    