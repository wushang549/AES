# Imports

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import json

# Funciones auxiliares

def pad(data, block_size=16):
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def read_bmp(file_path):
    with open(file_path, "rb") as f:
        bmp = f.read()
    
    header = bmp[:54]
    body = bmp[54:]
    
    return header, body


def write_bmp(file_path, header, body):
    with open(file_path, "wb") as f:
        f.write(header + body)


# Generación y guardado de material criptográfico

def generate_crypto_material():
    material = {
        "key": get_random_bytes(16).hex(),    # AES-128
        "iv": get_random_bytes(16).hex(),     # para CBC
        "nonce": get_random_bytes(8).hex()    # para CTR
    }
    return material


def save_crypto_material(material, output_file):
    with open(output_file, "w") as f:
        json.dump(material, f, indent=4)


def load_crypto_material(input_file):
    with open(input_file, "r") as f:
        material = json.load(f)
    
    return material

# Generar y guardar llaves

material = generate_crypto_material()

save_crypto_material(material, "mis_claves_31425.json")

print(material)

# Función general de cifrado

def encrypt_bmp(input_file, output_file, mode_name, material):
    header, body = read_bmp(input_file)
    
    key = bytes.fromhex(material["key"])

    if mode_name == "ECB":
        cipher = AES.new(key, AES.MODE_ECB)
        body_padded = pad(body)
        encrypted = cipher.encrypt(body_padded)
        encrypted = encrypted[:len(body)]

    elif mode_name == "CBC":
        iv = bytes.fromhex(material["iv"])
        cipher = AES.new(key, AES.MODE_CBC, iv=iv)
        body_padded = pad(body)
        encrypted = cipher.encrypt(body_padded)
        encrypted = encrypted[:len(body)]

    elif mode_name == "CTR":
        nonce = bytes.fromhex(material["nonce"])
        cipher = AES.new(key, AES.MODE_CTR, nonce=nonce)
        encrypted = cipher.encrypt(body)

    else:
        raise ValueError("Modo no soportado")

    write_bmp(output_file, header, encrypted)
    print(f"{mode_name} cifrado guardado en: {output_file}")

# Cifrar la imagen en los tres modos

material = load_crypto_material("mis_claves_31425.json")

encrypt_bmp("input.bmp", "ecb.bmp", "ECB", material)
encrypt_bmp("input.bmp", "cbc.bmp", "CBC", material)
encrypt_bmp("input.bmp", "ctr.bmp", "CTR", material)


# Función general de descifrado

def decrypt_bmp(input_file, output_file, mode_name, material):
    header, body = read_bmp(input_file)
    
    key = bytes.fromhex(material["key"])

    if mode_name == "ECB":
        cipher = AES.new(key, AES.MODE_ECB)
        decrypted = cipher.decrypt(pad(body))
        decrypted = decrypted[:len(body)]

    elif mode_name == "CBC":
        iv = bytes.fromhex(material["iv"])
        cipher = AES.new(key, AES.MODE_CBC, iv=iv)
        decrypted = cipher.decrypt(pad(body))
        decrypted = decrypted[:len(body)]

    elif mode_name == "CTR":
        nonce = bytes.fromhex(material["nonce"])
        cipher = AES.new(key, AES.MODE_CTR, nonce=nonce)
        decrypted = cipher.decrypt(body)

    else:
        raise ValueError("Modo no soportado")

    write_bmp(output_file, header, decrypted)
    print(f"{mode_name} descifrado guardado en: {output_file}")


# Descifrar los archivos generados

material = load_crypto_material("mis_claves_31425.json")

decrypt_bmp("ecb.bmp", "ecb_descifrada.bmp", "ECB", material)
decrypt_bmp("cbc.bmp", "cbc_descifrada.bmp", "CBC", material)
decrypt_bmp("ctr.bmp", "ctr_descifrada.bmp", "CTR", material)


# Función para alterar un byte

def flip_byte(file_path, output_path, position):
    with open(file_path, "rb") as f:
        data = bytearray(f.read())

    print("Byte original:", data[position])

    data[position] ^= 0xFF

    print("Byte modificado:", data[position])

    with open(output_path, "wb") as f:
        f.write(data)

    print("Archivo modificado guardado en:", output_path)


# Alterar una copia del archivo cifrado

flip_byte("ecb.bmp", "ecb_mod.bmp", 2000)
flip_byte("cbc.bmp", "cbc_mod.bmp", 2000)
flip_byte("ctr.bmp", "ctr_mod.bmp", 2000)


# Descifrar después de modificar un byte

material = load_crypto_material("mis_claves_31425.json")

decrypt_bmp("ecb_mod.bmp", "ecb_mod_descifrada.bmp", "ECB", material)
decrypt_bmp("cbc_mod.bmp", "cbc_mod_descifrada.bmp", "CBC", material)
decrypt_bmp("ctr_mod.bmp", "ctr_mod_descifrada.bmp", "CTR", material)


# Descifrado con las claves del compañero

material_companero = load_crypto_material("claves_companero.json")

decrypt_bmp(
    "imagen_companero.bmp",
    "imagen_companero_descifrada.bmp",
    "ECB",
    material_companero
)


# Prueba adicional: intentar con la llave incorrecta

mis_materiales = load_crypto_material("mis_claves_31425.json")

decrypt_bmp(
    "imagen_companero.bmp",
    "fallo_descifrado.bmp",
    "CBC",
    mis_materiales
)

