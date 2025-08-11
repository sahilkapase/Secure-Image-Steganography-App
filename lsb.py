import numpy as np
from PIL import Image

def embed_data_lsb(cover_image, data_bytes):
    cover_array = np.array(cover_image)
    flat = cover_array.flatten()
    data_len = len(data_bytes)
    length_bytes = data_len.to_bytes(4, 'big')
    full_data = length_bytes + data_bytes
    bits = ''.join(f'{byte:08b}' for byte in full_data)
    if len(bits) > len(flat):
        raise ValueError("Cover image is too small to hold the message.")
    for i, bit in enumerate(bits):
        flat[i] = (flat[i] & 0xFE) | int(bit)
    stego_array = flat.reshape(cover_array.shape)
    return Image.fromarray(stego_array)

def extract_data_lsb(stego_image):
    stego_array = np.array(stego_image)
    flat = stego_array.flatten()
    length_bits = ''.join(str(flat[i] & 1) for i in range(32))
    data_len = int(length_bits, 2)
    data_bits = ''.join(str(flat[i] & 1) for i in range(32, 32 + data_len * 8))
    data_bytes = bytes(int(data_bits[i:i+8], 2) for i in range(0, len(data_bits), 8))
    return data_bytes 