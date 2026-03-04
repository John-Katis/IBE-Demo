# Identity Based Encryption Demo

This demo contains `ibe.py`, which implements the [Boneh-Franklin scheme](https://en.wikipedia.org/wiki/Boneh%E2%80%93Franklin_scheme). This is the code for identity based encryption. In the following 3 files, there are 3 different demos:

- `min_use_example.py`: showcases encryption/decryption with a given ID. Also shows inability to decrypt a given ciphertext (which was encrypted with a given ID) using a different ID.

- `biometric_auth.py`: provides the biometric auth workflow in a simplified manner. In this demo `T_enroll` and `ID` are the original biometric template and ID. In real life, the user would store the encryption of their enroll template and ID to re-use. When authenticating, a new biometric template comes in `T_scan` and is checked against the original. No margin for error is allowed here.

- `hospital_data.py`: this demo shows how 3 hospitals can average all their data and learn the output. It showcases the limitation of simple Identity Based Encryption, which could be solved by more advanced, functional encryption schemes.

One example of a functional encryption scheme that could allow the hospitals to compute the average __over encrypted data__, would be [Inner Product Functional Encryption](https://eprint.iacr.org/2015/017.pdf), which is implemented by fellow Master Students in CS @ HSG - Cedric and Konstantin - [here](https://github.com/KonstantinWeh/PrivacyPreservingML/blob/main/src/cryptography/prototype/first_ipfe.py).

__To run__ everyting, just run the respective file of a demo to see the results.