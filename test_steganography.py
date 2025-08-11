"""
Comprehensive test suite for the Secure Multi-Media Steganography application.
Tests all edge cases, security features, and error conditions.
"""

import unittest
import tempfile
import os
import numpy as np
from PIL import Image
import wave
import struct
import hashlib
import base64
import re

# Import the steganography application
from steganography_app import SteganoApp, password_strength

class TestSteganoApp(unittest.TestCase):
    """Test cases for the SteganoApp class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.steg_app = SteganoApp()
        self.test_message = "Hello, this is a test message! 🚀"
        self.test_password = "MySecurePassword123!"
        self.test_key_hint = "My cat's name + 2023"
        
        # Create test image
        self.test_image = Image.new('RGB', (100, 100), color='white')
        
        # Create test audio file
        self.test_audio_path = self._create_test_audio()
    
    def tearDown(self):
        """Clean up test fixtures."""
        if hasattr(self, 'test_audio_path') and os.path.exists(self.test_audio_path):
            os.unlink(self.test_audio_path)
    
    def _create_test_audio(self):
        """Create a test WAV audio file."""
        temp_path = tempfile.mktemp(suffix='.wav')
        
        # Create a simple sine wave
        sample_rate = 44100
        duration = 1  # 1 second
        frequency = 440  # A4 note
        
        # Generate sine wave
        t = np.linspace(0, duration, int(sample_rate * duration), False)
        audio_data = np.sin(2 * np.pi * frequency * t) * 32767
        audio_data = audio_data.astype(np.int16)
        
        # Save as WAV
        with wave.open(temp_path, 'wb') as wav_file:
            wav_file.setnchannels(1)
            wav_file.setsampwidth(2)
            wav_file.setframerate(sample_rate)
            wav_file.writeframes(audio_data.tobytes())
        
        return temp_path

    def test_rsa_key_generation(self):
        """Test RSA key pair generation."""
        self.assertIsNotNone(self.steg_app.rsa_key)
        self.assertIsNotNone(self.steg_app.public_key)
        self.assertEqual(self.steg_app.rsa_key.size_in_bits(), 2048)

    def test_digital_signature_creation_and_verification(self):
        """Test digital signature creation and verification."""
        test_data = b"Test data for signature"
        
        # Create signature
        signature = self.steg_app.create_digital_signature(test_data)
        self.assertIsNotNone(signature)
        self.assertEqual(len(signature), 256)  # RSA-2048 signature size
        
        # Verify signature
        self.assertTrue(self.steg_app.verify_digital_signature(test_data, signature))
        
        # Test with modified data
        modified_data = b"Modified test data"
        self.assertFalse(self.steg_app.verify_digital_signature(modified_data, signature))

    def test_digital_signature_tampering_detection(self):
        """Test detection of tampered data."""
        original_data = b"Original secret data"
        signature = self.steg_app.create_digital_signature(original_data)
        
        # Tamper with the data
        tampered_data = b"Tampered secret data"
        
        # Verification should fail
        self.assertFalse(self.steg_app.verify_digital_signature(tampered_data, signature))

    def test_derive_key_edge_cases(self):
        """Test key derivation with edge cases."""
        salt = os.urandom(16)
        
        # Test empty password
        key = self.steg_app.derive_key("", salt)
        self.assertIsNone(key)
        
        # Test very long password
        long_password = "A" * 2000
        key = self.steg_app.derive_key(long_password, salt)
        self.assertIsNotNone(key)
        
        # Test normal password
        key = self.steg_app.derive_key(self.test_password, salt)
        self.assertIsNotNone(key)
        self.assertEqual(len(key), 32)  # AES-256 key size

    def test_encrypt_message_edge_cases(self):
        """Test message encryption with edge cases."""
        # Test empty message
        encrypted = self.steg_app.encrypt_message("", self.test_password, "")
        self.assertIsNone(encrypted)
        
        # Test very large message
        large_message = "A" * 1000000
        encrypted = self.steg_app.encrypt_message(large_message, self.test_password, "")
        self.assertIsNone(encrypted)
        
        # Test normal message
        encrypted = self.steg_app.encrypt_message(self.test_message, self.test_password, self.test_key_hint)
        self.assertIsNotNone(encrypted)
        self.assertGreater(len(encrypted), 0)

    def test_decrypt_message_edge_cases(self):
        """Test message decryption with edge cases."""
        # Test empty encrypted data
        message, hint = self.steg_app.decrypt_message(b"", self.test_password)
        self.assertIsNone(message)
        self.assertIsNone(hint)
        
        # Test too short encrypted data
        short_data = b"short"
        message, hint = self.steg_app.decrypt_message(short_data, self.test_password)
        self.assertIsNone(message)
        self.assertIsNone(hint)
        
        # Test normal encryption/decryption
        encrypted = self.steg_app.encrypt_message(self.test_message, self.test_password, self.test_key_hint)
        message, hint = self.steg_app.decrypt_message(encrypted, self.test_password)
        self.assertEqual(message, self.test_message)
        self.assertEqual(hint, self.test_key_hint)

    def test_compression_detection(self):
        """Test compression detection for different file types."""
        # Test PNG (lossless)
        png_info = self.steg_app.detect_compression("test.png")
        self.assertFalse(png_info['compressed'])
        self.assertEqual(png_info['format'], 'PNG')
        
        # Test JPEG (lossy)
        jpg_info = self.steg_app.detect_compression("test.jpg")
        self.assertTrue(jpg_info['compressed'])
        self.assertEqual(jpg_info['format'], 'JPEG')
        self.assertIsNotNone(jpg_info['warning'])
        
        # Test WAV (lossless)
        wav_info = self.steg_app.detect_compression("test.wav")
        self.assertFalse(wav_info['compressed'])
        self.assertEqual(wav_info['format'], 'WAV')
        
        # Test MP3 (lossy)
        mp3_info = self.steg_app.detect_compression("test.mp3")
        self.assertTrue(mp3_info['compressed'])
        self.assertEqual(mp3_info['format'], 'MP3')
        self.assertIsNotNone(mp3_info['warning'])

    def test_lsb_embedding_edge_cases(self):
        """Test LSB embedding with edge cases."""
        # Test empty data
        with self.assertRaises(ValueError):
            self.steg_app.embed_data_lsb(self.test_image, b"")
        
        # Test data too large for image
        large_data = b"A" * 100000
        with self.assertRaises(ValueError):
            self.steg_app.embed_data_lsb(self.test_image, large_data)
        
        # Test normal embedding
        test_data = b"Test data"
        stego_image = self.steg_app.embed_data_lsb(self.test_image, test_data)
        self.assertIsNotNone(stego_image)
        self.assertEqual(stego_image.size, self.test_image.size)

    def test_lsb_extraction_edge_cases(self):
        """Test LSB extraction with edge cases."""
        # Test None image
        with self.assertRaises(ValueError):
            self.steg_app.extract_data_lsb(None)
        
        # Test normal extraction
        test_data = b"Test data"
        stego_image = self.steg_app.embed_data_lsb(self.test_image, test_data)
        extracted_data = self.steg_app.extract_data_lsb(stego_image)
        self.assertEqual(extracted_data, test_data)

    def test_audio_embedding_edge_cases(self):
        """Test audio embedding with edge cases."""
        # Test empty data
        with self.assertRaises(ValueError):
            self.steg_app.embed_data_audio(self.test_audio_path, b"")
        
        # Test data too large for audio
        large_data = b"A" * 1000000
        with self.assertRaises(ValueError):
            self.steg_app.embed_data_audio(self.test_audio_path, large_data)
        
        # Test normal embedding
        test_data = b"Test audio data"
        stego_path = self.steg_app.embed_data_audio(self.test_audio_path, test_data)
        self.assertIsNotNone(stego_path)
        self.assertTrue(os.path.exists(stego_path))
        
        # Clean up
        if os.path.exists(stego_path):
            os.unlink(stego_path)

    def test_audio_extraction_edge_cases(self):
        """Test audio extraction with edge cases."""
        # Test normal extraction
        test_data = b"Test audio data"
        stego_path = self.steg_app.embed_data_audio(self.test_audio_path, test_data)
        extracted_data = self.steg_app.extract_data_audio(stego_path)
        self.assertEqual(extracted_data, test_data)
        
        # Clean up
        if os.path.exists(stego_path):
            os.unlink(stego_path)

    def test_encrypt_and_hide_edge_cases(self):
        """Test encrypt and hide with edge cases."""
        # Test empty inputs
        result, error = self.steg_app.encrypt_and_hide("", "", "")
        self.assertIsNone(result)
        self.assertIn("required", error)
        
        # Test unsupported file type
        result, error = self.steg_app.encrypt_and_hide("test.txt", self.test_message, self.test_password)
        self.assertIsNone(result)
        self.assertIn("Unsupported file type", error)
        
        # Test normal operation with image
        with tempfile.NamedTemporaryFile(suffix='.png', delete=False) as tmp_file:
            self.test_image.save(tmp_file.name)
            result, error = self.steg_app.encrypt_and_hide(tmp_file.name, self.test_message, self.test_password, self.test_key_hint)
            self.assertIsNotNone(result)
            self.assertIsNone(error)
            
            # Clean up
            os.unlink(tmp_file.name)
            if os.path.exists(result):
                os.unlink(result)

    def test_extract_and_decrypt_edge_cases(self):
        """Test extract and decrypt with edge cases."""
        # Test empty inputs
        result, hint, error = self.steg_app.extract_and_decrypt("", "")
        self.assertIsNone(result)
        self.assertIsNone(hint)
        self.assertIn("required", error)
        
        # Test unsupported file type
        result, hint, error = self.steg_app.extract_and_decrypt("test.txt", self.test_password)
        self.assertIsNone(result)
        self.assertIsNone(hint)
        self.assertIn("Unsupported file type", error)

    def test_integration_image_steganography(self):
        """Test complete image steganography workflow."""
        # Create test image
        with tempfile.NamedTemporaryFile(suffix='.png', delete=False) as tmp_file:
            self.test_image.save(tmp_file.name)
            
            # Encrypt and hide
            stego_path, error = self.steg_app.encrypt_and_hide(
                tmp_file.name, self.test_message, self.test_password, self.test_key_hint
            )
            self.assertIsNotNone(stego_path)
            self.assertIsNone(error)
            
            # Extract and decrypt
            message, hint, error = self.steg_app.extract_and_decrypt(stego_path, self.test_password)
            self.assertEqual(message, self.test_message)
            self.assertEqual(hint, self.test_key_hint)
            self.assertIsNone(error)
            
            # Clean up
            os.unlink(tmp_file.name)
            if os.path.exists(stego_path):
                os.unlink(stego_path)

    def test_integration_audio_steganography(self):
        """Test complete audio steganography workflow."""
        # Encrypt and hide
        stego_path, error = self.steg_app.encrypt_and_hide(
            self.test_audio_path, self.test_message, self.test_password, self.test_key_hint
        )
        self.assertIsNotNone(stego_path)
        self.assertIsNone(error)
        
        # Extract and decrypt
        message, hint, error = self.steg_app.extract_and_decrypt(stego_path, self.test_password)
        self.assertEqual(message, self.test_message)
        self.assertEqual(hint, self.test_key_hint)
        self.assertIsNone(error)
        
        # Clean up
        if os.path.exists(stego_path):
            os.unlink(stego_path)

    def test_wrong_password_handling(self):
        """Test handling of wrong passwords."""
        # Encrypt message
        encrypted = self.steg_app.encrypt_message(self.test_message, self.test_password, self.test_key_hint)
        
        # Try to decrypt with wrong password
        message, hint = self.steg_app.decrypt_message(encrypted, "WrongPassword123!")
        self.assertIsNone(message)
        self.assertIsNone(hint)

    def test_unicode_support(self):
        """Test support for Unicode characters."""
        unicode_message = "Hello 世界! 🌍 🚀 测试消息"
        encrypted = self.steg_app.encrypt_message(unicode_message, self.test_password, self.test_key_hint)
        message, hint = self.steg_app.decrypt_message(encrypted, self.test_password)
        self.assertEqual(message, unicode_message)

    def test_memory_management(self):
        """Test proper memory management and cleanup."""
        # Create multiple large objects
        large_messages = []
        for i in range(10):
            large_message = f"Large message {i}: " + "A" * 10000
            encrypted = self.steg_app.encrypt_message(large_message, self.test_password, "")
            large_messages.append(encrypted)
        
        # Verify all encryptions succeeded
        self.assertEqual(len(large_messages), 10)
        for encrypted in large_messages:
            self.assertIsNotNone(encrypted)

    def test_concurrent_operations(self):
        """Test handling of concurrent-like operations."""
        # Simulate multiple operations
        results = []
        for i in range(5):
            message = f"Message {i}"
            encrypted = self.steg_app.encrypt_message(message, self.test_password, "")
            decrypted, _ = self.steg_app.decrypt_message(encrypted, self.test_password)
            results.append(decrypted)
        
        # Verify all operations succeeded
        self.assertEqual(len(results), 5)
        for i, result in enumerate(results):
            self.assertEqual(result, f"Message {i}")


class TestPasswordStrength(unittest.TestCase):
    """Test cases for password strength analysis."""
    
    def test_empty_password(self):
        """Test empty password handling."""
        score, strength, feedback, color = password_strength("")
        self.assertEqual(score, 0)
        self.assertEqual(strength, "No password")
    
    def test_very_weak_password(self):
        """Test very weak password."""
        score, strength, feedback, color = password_strength("123")
        self.assertLessEqual(score, 3)
        self.assertEqual(strength, "Very Weak")
        self.assertEqual(color, "red")
    
    def test_weak_password(self):
        """Test weak password."""
        score, strength, feedback, color = password_strength("password")
        self.assertLessEqual(score, 5)
        self.assertEqual(strength, "Weak")
        self.assertEqual(color, "orange")
    
    def test_moderate_password(self):
        """Test moderate password."""
        score, strength, feedback, color = password_strength("Password123")
        self.assertLessEqual(score, 7)
        self.assertEqual(strength, "Moderate")
        self.assertEqual(color, "yellow")
    
    def test_strong_password(self):
        """Test strong password."""
        score, strength, feedback, color = password_strength("MySecurePass123!")
        self.assertGreaterEqual(score, 8)
        self.assertIn(strength, ["Strong", "Very Strong"])
        self.assertIn(color, ["lightgreen", "green"])
    
    def test_very_strong_password(self):
        """Test very strong password."""
        score, strength, feedback, color = password_strength("MyVerySecurePassword123!@#$%")
        self.assertGreaterEqual(score, 10)
        self.assertEqual(strength, "Very Strong")
        self.assertEqual(color, "green")
    
    def test_common_patterns(self):
        """Test detection of common patterns."""
        score, strength, feedback, color = password_strength("password123")
        self.assertIn("Avoid common patterns", feedback)
    
    def test_character_variety(self):
        """Test character variety analysis."""
        score, strength, feedback, color = password_strength("abcdefgh")
        self.assertIn("Uppercase letters", feedback)
        self.assertIn("Numbers", feedback)
        self.assertIn("Special characters", feedback)


class TestSecurityFeatures(unittest.TestCase):
    """Test cases for security features."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.steg_app = SteganoApp()
    
    def test_key_derivation_iterations(self):
        """Test that key derivation uses sufficient iterations."""
        salt = os.urandom(16)
        password = "test_password"
        
        # This test verifies that the key derivation is computationally expensive
        # (indicating high iteration count)
        import time
        start_time = time.time()
        key = self.steg_app.derive_key(password, salt)
        end_time = time.time()
        
        # Key derivation should take some time due to high iteration count
        self.assertGreater(end_time - start_time, 0.01)  # At least 10ms
        self.assertIsNotNone(key)
    
    def test_random_salt_generation(self):
        """Test that salts are random and unique."""
        salts = set()
        for _ in range(100):
            salt = self.steg_app.generate_salt()
            self.assertEqual(len(salt), 16)
            self.assertNotIn(salt, salts)
            salts.add(salt)
    
    def test_random_iv_generation(self):
        """Test that IVs are random and unique."""
        # This is tested indirectly through encryption
        message = "Test message"
        password = "test_password"
        
        encrypted1 = self.steg_app.encrypt_message(message, password, "")
        encrypted2 = self.steg_app.encrypt_message(message, password, "")
        
        # Same message and password should produce different ciphertexts due to random IV
        self.assertNotEqual(encrypted1, encrypted2)
    
    def test_signature_uniqueness(self):
        """Test that signatures are unique for different data."""
        data1 = b"Test data 1"
        data2 = b"Test data 2"
        
        sig1 = self.steg_app.create_digital_signature(data1)
        sig2 = self.steg_app.create_digital_signature(data2)
        
        self.assertNotEqual(sig1, sig2)


def run_comprehensive_tests():
    """Run all comprehensive tests."""
    print("🧪 Running Comprehensive Steganography Tests...")
    print("=" * 60)
    
    # Create test suite
    test_suite = unittest.TestSuite()
    
    # Add test classes
    test_suite.addTest(unittest.makeSuite(TestSteganoApp))
    test_suite.addTest(unittest.makeSuite(TestPasswordStrength))
    test_suite.addTest(unittest.makeSuite(TestSecurityFeatures))
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(test_suite)
    
    # Print summary
    print("\n" + "=" * 60)
    print("📊 Test Summary:")
    print(f"Tests run: {result.testsRun}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    print(f"Success rate: {((result.testsRun - len(result.failures) - len(result.errors)) / result.testsRun * 100):.1f}%")
    
    if result.failures:
        print("\n❌ Failures:")
        for test, traceback in result.failures:
            print(f"  - {test}: {traceback}")
    
    if result.errors:
        print("\n❌ Errors:")
        for test, traceback in result.errors:
            print(f"  - {test}: {traceback}")
    
    if not result.failures and not result.errors:
        print("\n🎉 All tests passed! The application is ready for production use.")
    
    return result.wasSuccessful()


if __name__ == "__main__":
    # Run comprehensive tests
    success = run_comprehensive_tests()
    
    # Exit with appropriate code
    exit(0 if success else 1) 