from ibe import BF_IBE
from colorama import Back, Style


# Biometric template - fake SHA-256
T_enroll = b"7f9ad2c04cb0971aa8c12e5caa9db77ac901ba77dfbbfea44ec1c2afbeef0001"

ID = "alice@example.com"
biometric_hash = bytes.fromhex("7f9ad2c04cb0971aa8c12e5caa9db77ac901ba77dfbbfea44ec1c2afbeef0001")

ibe = BF_IBE()
params, msk = ibe.setup()

ct_bio = ibe.encrypt(params, ID, T_enroll)

### At this point, alice would store the following locally:

# {
#   "identity": "alice@example.com",
#   "ciphertext": "<U, V IBE ciphertext>"
# }

# ------------------------------------------------------------
# Authentication attempt

### Alice scans her biometric again, gets T_scan (fake SHA-256)
T_scan = b"7f9ad2c04cb0971aa8c12e5caa9db77ac901ba77dfbbfea44ec1c2afbeef0001"

### Alice derives private key, re-using the mask
d_alice = ibe.extract(msk, "alice@example.com")

### Decrypt the stored, encrypted template
T_decrypted = ibe.decrypt(d_alice, ct_bio)

### Compare scan with decryption
if T_scan == T_decrypted:
    print(Back.GREEN + "Biometric authentication successful!" + Style.RESET_ALL)
else:
    print(Back.RED + "Authentication failed." + Style.RESET_ALL)