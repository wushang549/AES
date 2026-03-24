from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import base64
import os

LLAVE = os.urandom(16)
MENSAJE = "Codigo de prueba para la tarea de Vanessa"

def cifrar(mensaje, llave):
    iv = os.urandom(16)
    cipher = AES.new(llave, AES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(mensaje.encode(), AES.block_size))
    resultado = iv + ct
    return base64.b64encode(resultado).decode()


def descifrar(cifrado_b64, llave):
    datos = base64.b64decode(cifrado_b64)
    iv = datos[:16]
    ct = datos[16:]
    cipher = AES.new(llave, AES.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ct), AES.block_size)
    return pt.decode()


msg1 = cifrar(MENSAJE, LLAVE)
msg2 = cifrar("Prueba 1", LLAVE)
msg3 = cifrar("Prueba 2", LLAVE)

print("Llave generada (hex):", LLAVE.hex())
print("Mensaje 1:", msg1)
print("Mensaje 2:", msg2)
print("Mensaje 3:", msg3)
print("\nDescifrado mensaje 1:", descifrar(msg1, LLAVE))
print("\nTamaño del mensaje original en bytes:", len(MENSAJE.encode()))
print("Tamaño del cifrado en base64 en bytes:", len(msg1.encode()))