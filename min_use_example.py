from ibe import BF_IBE
from colorama import Back, Style


ibe = BF_IBE()
params, msk = ibe.setup()

ID = "student1@uni.ch"
d_ID = ibe.extract(msk, ID)

plaintext = b"\x00" * 32
ct = ibe.encrypt(params, ID, plaintext)
pt = ibe.decrypt(d_ID, ct)

if pt == plaintext:
    print(Back.GREEN + "\nDecryption OK" + Style.RESET_ALL)
else:
    print(Back.RED + "\nDecryption failed" + Style.RESET_ALL)

print(Back.BLUE + "Plaintext:" + Style.RESET_ALL + f" {pt}")
print(Back.BLUE + "Ciphertext:" + Style.RESET_ALL + f" {ct}\n")

print(Back.YELLOW + "Now trying to decrypt with a different ID but same ct" + Style.RESET_ALL)



### Example of diferent ID

ID_diff = "student2@uni.ch"
d_ID_diff = ibe.extract(msk, ID_diff)

pt_diff = ibe.decrypt(d_ID_diff, ct)

if pt_diff == plaintext:
    print(Back.GREEN + "\nDecryption OK" + Style.RESET_ALL)
else:
    print(Back.RED + "\nDecryption failed" + Style.RESET_ALL)

print(Back.BLUE + "Plaintext with new ID:" + Style.RESET_ALL + f" {pt_diff}")
print(Back.BLUE + "Ciphertext (old):" + Style.RESET_ALL + f" {ct}\n")



### Normal flow for the new ID

# plaintext_diff = b"\x01" * 32
# ct_diff = ibe.encrypt(params, ID_diff, plaintext_diff)
# pt_diff = ibe.decrypt(d_ID_diff, ct_diff)

# if pt_diff == plaintext_diff:
#     print("Decryption OK for different ID")
#     print(f"Plaintext: {pt_diff}")
#     print(f"Ciphertext: {ct_diff}")