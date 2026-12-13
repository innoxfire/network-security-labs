#!/usr/bin/env python3
"""Lab 3 - Task 2: recover the victim's password after a KRACK nonce reuse.

When the attacker replays handshake message 3, the victim reinstalls its key and
resets its CCMP packet number (PN). Two of its frames then reuse the same PN, so
AES-CTR produces the same keystream K for both:

    C_known   = P_known   XOR K     (a known upload: expense-form.txt)
    C_unknown = P_unknown XOR K     (the login POST that carries the flag)
    C_known XOR C_unknown = P_known XOR P_unknown      (K cancels out)
    => P_unknown = (C_known XOR C_unknown) XOR P_known

The two bodies below are the `data.data` field of those frames, obtained with:
    tshark -r capture.pcap -Y "frame.number==245 || frame.number==422" \\
           -T fields -e data.data
"""

# data.data = 8-byte CCMP header (cleartext, holds the PN) + encrypted payload
# (LLC/SNAP 8 + IP 20 + TCP 20 + data + MIC 8).
C_KNOWN = (
    "ffad1c300c0652540b6ab1d1b988046023fe0a328673067b5a309fa9735eeaeb24cc66560922"
    "a3176f197995e29ee660d9224da85d477a09a4f1bbcc607f830956ad9e6ee360823630372f83"
    "7dd155489c31db428a63f81135e479819aca906589e6214e76531ab45ea687f55a6bb42b1dee"
    "07bac6bbf4421f130b168dda4c8554868173ca10b132661ea627a9146ac9d8456bb05f182f18"
    "10371ee74bff6a9cc15e56329fa245743422cd8e199c53df36753ffae7d0e13db76471073b4d"
    "2859c296e33d72a09e00b3d1cb365bdf53065931f7508c574ce052da66d6b1a4db3ccd10a06b"
    "31441cc8d50710094e9ddcc7771f46f6a9797459fa2320a841966a41a89ab615e1d27a92779f"
    "ac7d45a9474fe62ba58e1188b1175ad5b9234b2d2ef1bde5d390689c73744e0d96b921892280"
    "549c3d64c74f474c6e4f199296de1d47404f858c29a28eb871626ea9f0566baba12ca5f66e81"
    "db94375fc66063416e585c89ea98dcd8e7f5e67112bf30aafb6cddf7c0407979a94d62ca1d95"
    "8fdb22216fc151e1457428fb3c2c9616bbdddb761757df70172f680f00e0742c04ebd0b71e74"
    "275ecc97f14304d68a70e4aea9e647f085c9a4af4c0415342bbdbe23af52d0925d519eaa8dd1"
    "4cbc22e3de7ca8138449918f0342b4d78bc160ef270f86fcc724e35d78217e0fda589e7af6fb"
    "0c163cb68cb36179f374ef3a668a688d1efcd2aa71c53c8e3c125fdec410235923bcf64ff3d2"
    "30513de17ac102e68fc14b1d299a89f935f66172dfcd17ca97c1395d37ce586d692e8a009b75"
    "c982a832a32c2d3b7dc86a298f529a86f24fec84714c5fcd3187860ae341eda3d09e9e95652a"
    "b5a531920cd0d0340f707614673994f756e7961befdeccd4b6841ade10c06ac2e5475461c1ba"
    "4931b9ebdef29ba7330ac5d45843a135006a0232974afb4de1c3033d896bde64723801a501af"
    "ce8f4280e30a62cd9ff79f409ff2a7be5fcfc99d84811909b2d8f6774616474d93fdcf7646e9"
    "34e56696841bee59c3e54f554e44b21cbc07805c7580aea6005e339b77fdd8f5090ddea4a670"
    "1226d19f2f20e9f0d27cdbdb4bf29743f7d4d1be1f2061f7ab012d77999c04e1dd451c6aac6f"
    "659594f867f6ead2b5e6b7c10a959354add503510af9151d2757a57daedb88c4c31609794fcb"
    "89d928d8c3d87973f9d084fdc2ff4ddf55ff1fa9d2e171c2287a0c6eadbd71a27164d95abf9f"
    "aff9866d5796ab2ca6d37deecaa2d0bf2dafc7f63abd45edd4344581dadfa3d577f239d728d2"
    "6e4bbb8599f64376ba6081211a9438b17f5d4e96c9fd65a4aac7fdfe84fd79b1b857ae7e3f1d"
    "4b35b11b6448da80dc5c2bb335125ced4a9c294ee743b2032519c77e8b2d89fa95139c104f46"
    "d70e8635ffb70d03d25940483fcc95d5702877eb010bd511f656336c053240d467104cfd19f9"
    "7bc6123f2c13610ac38a40cd62f6d7df3f9a2191eda96fa07bea94a82fcc02d77b13cb6f42e6"
    "648a482459ce1ceef8ccdb14937b612abe037b68c1777888549906f5e5052a8adec605fa875f"
    "70cb072387a164fc8f2ccd186e8e648e5770469fa97ef8a8fe002f676154ffe4bc3bf354cb49"
    "5fbbdb4af266ba13133b5231433fd2f92b1298f8ebf11ab142049c44004343676db55d0c7952"
    "b661cc439a745938bbb3a2693ba94d3c1576e5f3515a82a0741676ca5d8909405c3f5456946c"
    "0f9be39a94bf232511cb5b2fccb6c26ed54eec70274e0ef1b69941db34bea27ee33aeefbd235"
    "13ca59684f5e751ba063e889180c098ecf61993ad8029a01bfbe9ff4ee857ac22257f5f3e08f"
    "57ca87682466e957e035ae1a25c6537e393f4625a948195a0231eb67555dfb68c0e7d011c9cb"
    "47d78de31e0a2069aa83978489ac6449aee8b36fdb80ba33de78fd272baa91694783049a6916"
    "a6dc3819793ed77c2221720ae499474f96390b86d6cf8a8062726566bab71cd33a82066f8f6e"
    "6807f256ec6368ab52ff3e40e6eef732b0"
)
C_UNKNOWN = (
    "ffad1c300c0652540b6ab473b988046023fe0e908673067b5a309fa90cddeaebc096e5399c17"
    "e9ad6f197995b4c7e660c82e53b95d3b3816edd9fbcc050b920129d9fe0cab4a981c0a0e57f6"
    "46ec6477b811ea16e24dc93170e27f819f90bd5dfabb7917230e479337e2caad5d76e86650bf"
    "53e49af2a0104c014e06c79006950fd4ce23da58fe633e4df875f04c33f9ef3b39e316407c51"
    "004646b411b63faceb38115df9c62c213322d2c318d355d5692632b3e0dffe21a16f230a7203"
    "2b5fde9ea02e3eec8b46bf9881794f984c010964a1479d0159a54a8e6fc6b8b6c557ff63a97a"
    "20506416bf6a249b68"
)

FORM_FILE = "expense-form.txt"   # the exact bytes the victim uploaded
MARKER = b"netsec{"


def main():
    known = bytes.fromhex(C_KNOWN)
    unknown = bytes.fromhex(C_UNKNOWN)
    form = open(FORM_FILE, "rb").read()

    # Drop the cleartext CCMP header of each frame; the rest shares one keystream.
    x = bytes(a ^ b for a, b in zip(known[8:], unknown[8:]))   # = P_known XOR P_unknown

    # The form bytes sit after the encrypted LLC/IP/TCP headers (~48 bytes), so
    # slide the known plaintext until the recovered text shows the flag marker.
    for shift in range(len(x)):
        out = bytes(x[shift + i] ^ form[i] for i in range(min(len(form), len(x) - shift)))
        if MARKER in out:
            s = out.find(MARKER)
            print("flag:", out[s:out.find(b"}", s) + 1].decode("latin-1"))
            return
    print("flag not found: check the two frames share PN and transmitter address")


if __name__ == "__main__":
    main()
