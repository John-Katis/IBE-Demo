from ibe import BF_IBE
import struct
from colorama import Back, Style


# ------------------------------------------------------------------
# Mock patient data (4 patients per hospital)
# ------------------------------------------------------------------

HOSPITAL_DATA = {
    "HospitalA": [
        {"hr": 80, "temp": 36.7, "oxy": 98},
        {"hr": 76, "temp": 36.8, "oxy": 97},
        {"hr": 88, "temp": 37.0, "oxy": 99},
        {"hr": 72, "temp": 36.6, "oxy": 96},
    ],
    "HospitalB": [
        {"hr": 90, "temp": 37.2, "oxy": 96},
        {"hr": 85, "temp": 37.1, "oxy": 97},
        {"hr": 92, "temp": 37.3, "oxy": 96},
        {"hr": 87, "temp": 37.0, "oxy": 95},
    ],
    "HospitalC": [
        {"hr": 70, "temp": 36.4, "oxy": 99},
        {"hr": 75, "temp": 36.5, "oxy": 98},
        {"hr": 78, "temp": 36.7, "oxy": 97},
        {"hr": 72, "temp": 36.6, "oxy": 98},
    ],
}



# ------------------------------------------------------------------
# Helpers for packing/unpacking 3 floats into bytes
# ------------------------------------------------------------------

def encode_stats(hr, temp, oxy):
    return struct.pack(">ddd", hr, temp, oxy)  # big-endian, 3 x float64 (24 bytes)



def decode_stats(b):
    return struct.unpack(">ddd", b)



# ------------------------------------------------------------------
# Compute local averages
# ------------------------------------------------------------------

def compute_local_avg(records):
    n = len(records)
    avg_hr   = sum(r["hr"]   for r in records) / n
    avg_temp = sum(r["temp"] for r in records) / n
    avg_oxy  = sum(r["oxy"]  for r in records) / n
    return avg_hr, avg_temp, avg_oxy



# ------------------------------------------------------------------
# Simulate the whole 3‑hospital protocol
# ------------------------------------------------------------------

if __name__ == "__main__":

    # 1) Initial global IBE setup (shared among all hospitals)
    ibe = BF_IBE()
    params, msk = ibe.setup()

    # Hospitals extract private keys
    priv_keys = {
        name: ibe.extract(msk, name)
        for name in HOSPITAL_DATA.keys()
    }

    # 2) Each hospital computes local statistics and encrypts them
    encrypted_messages = {}   # hospital_name → ciphertext
    plaintext_avgs = {}       # shown only to verify correctness

    print("\n" + Back.MAGENTA + "=== Each hospital computes encryptions for other hospitals ===" + Style.RESET_ALL + "\n")
    for name, patients in HOSPITAL_DATA.items():
        avg_hr, avg_temp, avg_oxy = compute_local_avg(patients)
        plaintext_avgs[name] = (avg_hr, avg_temp, avg_oxy)

        # The three values are packed into a single byte string (24 bytes total)
        msg = encode_stats(avg_hr, avg_temp, avg_oxy)

        # Encrypt FOR ALL OTHER HOSPITALS
        cts_for_others = {}
        for other in HOSPITAL_DATA.keys():

            if other == name:
                continue

            ct = ibe.encrypt(params, other, msg)
            cts_for_others[other] = ct

        encrypted_messages[name] = cts_for_others

        print(Back.BLUE + f"\n {name} computed local avg (HR={avg_hr:.2f}, TEMP={avg_temp:.2f}, OXY={avg_oxy:.2f}) and encrypted:" + Style.RESET_ALL)
        for other, ct in cts_for_others.items():
            print("\n   " + Back.YELLOW + f"→ ciphertext for" + Style.RESET_ALL + f" {other}: {ct}\n")


    # 3) Each hospital receives ciphertexts from the other two,
    #    decrypts, and computes GLOBAL average (on its own)
    print("\n" + Back.MAGENTA + "=== Each hospital computes the GLOBAL average ===" + Style.RESET_ALL + "\n\n")
    for receiver in HOSPITAL_DATA.keys():

        received_stats = []
        received_stats.append(plaintext_avgs[receiver])   # include itself

        # receive ciphertexts from all other hospitals
        for sender in HOSPITAL_DATA.keys():
            if sender == receiver:
                continue
            
            U, V = encrypted_messages[sender][receiver]
            decoded = ibe.decrypt(priv_keys[receiver], (U, V))
            # Unpacking the resulting bytes gives us the three averages (hr, temp, oxy) for that sender
            stats = decode_stats(decoded)
            received_stats.append(stats)

        # compute global averages
        N = len(received_stats)
        global_hr   = sum(s[0] for s in received_stats) / N
        global_temp = sum(s[1] for s in received_stats) / N
        global_oxy  = sum(s[2] for s in received_stats) / N

        print(Back.CYAN + f"{receiver} sees global averages:" + Style.RESET_ALL)
        print(f"  HR:   {global_hr:.2f}")
        print(f"  TEMP: {global_temp:.2f}")
        print(f"  OXY:  {global_oxy:.2f}\n")
        print(f"  (local avg was: HR={plaintext_avgs[receiver][0]:.2f}, TEMP={plaintext_avgs[receiver][1]:.2f}, OXY={plaintext_avgs[receiver][2]:.2f})")
        print(f"  ({receiver} sees:")
        print(f"          HR={received_stats[1][0]:.2f}, TEMP={received_stats[1][1]:.2f}, OXY={received_stats[1][2]:.2f})")
        print(f"          HR={received_stats[2][0]:.2f}, TEMP={received_stats[2][1]:.2f}, OXY={received_stats[2][2]:.2f})\n")
