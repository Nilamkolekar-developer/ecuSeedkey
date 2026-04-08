import 'dart:typed_data';

import 'package:ap_diagnostic/enum/seedkeyIndexType.dart';
import 'package:convert/convert.dart';

import 'package:ecu_seedkey/security_access_unblocker.dart';

import 'package:pointycastle/api.dart';
import 'package:pointycastle/block/aes.dart';
import 'package:pointycastle/block/modes/cbc.dart';
import 'package:pointycastle/digests/ripemd160.dart';

class ECUCalculateSeedkey {
  Map<String, dynamic> calculateSeedKey(
    SEEDKEYINDEXTYPE seedkeyindex,
    int numseedbytes,
    Uint8List seed,
  ) {
    try {
      Uint8List keyBuffer = Uint8List(32);
      int numkeybytes = 0;

      switch (seedkeyindex) {
        // --- GROUP 1: HASH BASED (RIPEMD160) ---
        case SEEDKEYINDEXTYPE.SIMPSON_MDCS162_SECURITY:
        case SEEDKEYINDEXTYPE.SIMPSON_MD1CC878_SECURITY:
        case SEEDKEYINDEXTYPE.RE_SEEDKEY_EPM44:
        case SEEDKEYINDEXTYPE.BAJAJ_EMS_SECURITY:
        case SEEDKEYINDEXTYPE.BAJAJ_M17_SECURITY:
        case SEEDKEYINDEXTYPE.KOEL_AUTO_BS4:
        case SEEDKEYINDEXTYPE.Sanitas_BOSCH_BS6_PROD:
        case SEEDKEYINDEXTYPE.KOEL_CPCB4_MID_HP_ECU:
        case SEEDKEYINDEXTYPE.KOEL_CPCB4_HIGH_HP_ECU:
        case SEEDKEYINDEXTYPE.KOEL_CPCB4_LOW_HP_ECU:
        case SEEDKEYINDEXTYPE.KOEL_BOSCH_BS6:
        case SEEDKEYINDEXTYPE.SML_BOSCH_BS6_PROD:
        case SEEDKEYINDEXTYPE.FLASH_KOEL_BOSCH_F6_CPCB4:
        case SEEDKEYINDEXTYPE.GREAVES_LIGIER_BOSCH_PV:
        case SEEDKEYINDEXTYPE.GREAVES_POWER_BOSCH_CPCB4:
        case SEEDKEYINDEXTYPE.TATA_CPCB4_SEC:
          final hashed = getHash(seed, seedkeyindex.name);
          keyBuffer.setRange(0, 8, hashed.sublist(0, 8));
          numkeybytes = 8;
          break;

        // --- GROUP 2: DELPHI / DASHBOARD ---
        case SEEDKEYINDEXTYPE.GREAVES_LIGIER_DELPHI:
          final reversedSeed = Uint8List.fromList(seed.reversed.toList());
          final seedVal = _bytesToUint32(reversedSeed);
          final keyVal = SecurityAccessUnlocker().computeUnlockKey(seedVal);
          final kBytes = _uint32ToBytes(keyVal);
          keyBuffer.setRange(0, 4, kBytes.reversed.toList());
          numkeybytes = 4;
          break;

        case SEEDKEYINDEXTYPE.GREAVES_LIGIER_DASHBOARD:
          final reversedSeed = Uint8List.fromList(seed.reversed.toList());
          final seedVal = _bytesToUint32(reversedSeed);
          final keyVal = getDashboardKey(seedVal, 133);
          final kBytes = _uint32ToBytes(keyVal);
          keyBuffer.setRange(0, 4, kBytes.reversed.toList());
          numkeybytes = 4;
          break;

        // --- GROUP 3: AES BASED ---
        case SEEDKEYINDEXTYPE.GREAVES_LIGIER_ADM:
        case SEEDKEYINDEXTYPE.SEEDKEY_DCU_BS6_PROG:
          final privKey = Uint8List.fromList(List.generate(16, (i) => i));
          final iv = Uint8List(16);
          final encrypted = calculateKeyUsingAes128(seed, privKey, iv);
          keyBuffer.setRange(0, encrypted.length, encrypted);
          numkeybytes = encrypted.length;
          break;

        // --- GROUP 4: ROYAL ENFIELD (RE) ---
        case SEEDKEYINDEXTYPE.RE_SEEDKEY:
        case SEEDKEYINDEXTYPE.RE_SEEDKEY_M4C:
          final sVal = _bytesToUint32(
            Uint8List.fromList(seed.reversed.toList()),
          );
          final reKey = getREKey(sVal, 0x3DFA2EAE7835BC4F);
          if (reKey != null) {
            keyBuffer.setRange(0, 4, reKey);
            numkeybytes = 4;
          }
          break;

        case SEEDKEYINDEXTYPE.RE_SEEDKEY_M4A:
          final sVal = _bytesToUint32(
            Uint8List.fromList(seed.reversed.toList()),
          );
          if (sVal == 0xFFFFFFFF) {
            keyBuffer.setRange(0, 4, [0xFF, 0xFF, 0xFF, 0xFF]);
          } else {
            final reKey = getREKey(sVal, 0xD5785A2DB93831AD);
            if (reKey != null) keyBuffer.setRange(0, 4, reKey);
          }
          numkeybytes = 4;
          break;

        case SEEDKEYINDEXTYPE.RE_SEEDKEY_MONNALISA:
        case SEEDKEYINDEXTYPE.CLPL_SEEDKEY_MONNALISA:
          final sVal = _bytesToUint32(
            Uint8List.fromList(seed.reversed.toList()),
          );
          final mask = (seedkeyindex == SEEDKEYINDEXTYPE.RE_SEEDKEY_MONNALISA)
              ? 0x8A4B7251
              : 0x96805B56;
          final mKey = generateKeyForMonalisa(sVal, mask);
          keyBuffer.setRange(0, 4, mKey);
          numkeybytes = 4;
          break;

        // --- GROUP 5: BOSCH BS6 PROD ---
        case SEEDKEYINDEXTYPE.GREAVES_BOSCH_BS6_PROD:
          if (numseedbytes == 4) {
            int longseed =
                ((seed[0] << 24) | (seed[1] << 16) | (seed[2] << 8) | seed[3]) &
                0xFFFFFFFF;
            int mask2 = 0xEDC17789;
            int numshift = (longseed & 0x000F0000) >> 16;
            int dir = (longseed & 0x00000008) >> 3;

            for (int ct = 0; ct < numshift; ct++) {
              if ((longseed & 0x00000007) != 5) {
                if (dir != 0x00) {
                  longseed =
                      ((longseed >> 1) & 0x7FFFFFFF) |
                      ((longseed << 31) & 0xFFFFFFFF);
                } else {
                  longseed =
                      ((longseed << 1) & 0xFFFFFFFF) |
                      ((longseed >> 31) & 0x00000001);
                }
              } else {
                break;
              }
            }
            int dKeyU32 = (longseed ^ mask2) & 0xFFFFFFFF;
            for (int i = 3; i >= 0; i--) {
              keyBuffer[i] = dKeyU32 & 0xFF;
              dKeyU32 >>= 8;
            }
            numkeybytes = 4;
          }
          break;
        // ---------- GROUP 6: CLPL / IMMOBILIZER ----------
        case SEEDKEYINDEXTYPE.CLPL_SEEDKEY_IMMOBILISER:
          int defKey = 0x1C2D3E4F;
          int sImm = _bytesToUint32(Uint8List.fromList(seed.reversed.toList()));
          int xorVal = ((~sImm) & 0xFFFFFFFF) ^ defKey;
          Uint8List kBytesImm = _uint32ToBytes(xorVal);
          // C#: Array.Reverse(key)
          List<int> reversedK = kBytesImm.reversed.toList();
          // C#: byte byte1 = key[1]; key[1] = key[3]; key[3] = byte1;
          int b1 = reversedK[1];
          reversedK[1] = reversedK[3];
          reversedK[3] = b1;
          keyBuffer.setRange(0, 4, reversedK);
          numkeybytes = 4;
          break;

        case SEEDKEYINDEXTYPE.CLPL_SEEDKEY_SPEEDO:
          Uint8List tempK = Uint8List(4);
          tempK[1] = seed[1] & 0xAA;
          tempK[2] = seed[2] & 0x55;
          tempK[0] = seed[0];
          tempK[3] = ((seed[3] & 0x55) << 1) | ((seed[3] & 0xAA) >> 1);
          int n = (seed[0] & 0x03) + 1;
          int tVal = _bytesToUint32(tempK);
          int kv1 = (tVal << n) & 0xFFFFFFFF;
          int overflow = (tVal >> (32 - n)) & 0xFFFFFFFF;
          kv1 |= overflow;
          keyBuffer.setRange(0, 4, _uint32ToBytes(kv1).reversed.toList());
          numkeybytes = 4;
          break;

        // ---------- GROUP 7: VECV ----------
        case SEEDKEYINDEXTYPE.SEEDKEYALGO_VECV_ADVANTEK_BS6_01:
        case SEEDKEYINDEXTYPE.SEEDKEYALGO_VECV_EV_01:
          String clearT = byteArrayToHexString(seed).toLowerCase();
          String secK =
              (seedkeyindex ==
                  SEEDKEYINDEXTYPE.SEEDKEYALGO_VECV_ADVANTEK_BS6_01)
              ? "VECVaT3867B3b480"
              : "KEYDIAGTATA4EV05";
          if (seedkeyindex == SEEDKEYINDEXTYPE.SEEDKEYALGO_VECV_EV_01) {
            clearT = "4d55282d3f463a4559314e17" + clearT;
          }
          final encBytes = encrypt(
            clearT,
            secK,
            "STRING",
            "00000000000000000000000000000000",
          );
          if (seedkeyindex ==
              SEEDKEYINDEXTYPE.SEEDKEYALGO_VECV_ADVANTEK_BS6_01) {
            keyBuffer.setRange(0, 16, encBytes.sublist(0, 16));
            numkeybytes = 16;
          } else {
            keyBuffer.setRange(0, 4, encBytes.sublist(12, 16));
            numkeybytes = 4;
          }
          break;

        case SEEDKEYINDEXTYPE.SEEDKEYALGO_VECV_BOSCH_BS6_01:
          // 1. Create a 2-byte array for the seed (Equivalent to: new byte[2])
          Uint8List seedBytes = Uint8List(2);

          // 2. Safely copy from the incoming seed
          int bytesToCopy = seed.length < 2 ? seed.length : 2;
          seedBytes.setRange(0, bytesToCopy, seed.sublist(0, bytesToCopy));

          // 3. Calculate the 2-byte key
          Uint8List keyArray = calculateSeedForVECV01(seedBytes);

          // 4. Fill the 32-byte buffer with zeros initially
          keyBuffer.fillRange(0, 32, 0);

          // 5. Safe copy: Match the C# Array.Copy(keyArray, 0, key, 0, 2)
          // We use keyArray.length to ensure we don't exceed the source size
          if (keyArray.isNotEmpty) {
            int keyCopyLen = keyArray.length < 2 ? keyArray.length : 2;
            keyBuffer.setRange(0, keyCopyLen, keyArray.sublist(0, keyCopyLen));
          }

          // 6. Set numkeybytes to 8 (Padding is handled by the zeros in the buffer)
          numkeybytes = 8;
          break;

        case SEEDKEYINDEXTYPE.SEEDKEYALGO_VECV_DELPHI_BS6_01:
          // 1. Safety check
          if (seed.length < 4) {
            numkeybytes = 0;
            break;
          }

          // 2. Extract seed bytes
          Uint8List seedBytes2 = seed.sublist(2, 4);

          // 3. Calculate key
          Uint8List keyArray2 = calculateSeedForVECV01(seedBytes2);

          // 4. Update the existing keyBuffer
          // Since you return keyBuffer at the end, write directly to it.
          keyBuffer.fillRange(0, 32, 0); // Clear previous data

          if (keyArray2.length >= 2) {
            // This places the 2-byte result into index 2 and 3 of the buffer
            keyBuffer.setRange(2, 4, keyArray2.sublist(0, 2));
          }

          numkeybytes = 4;
          break;

        case SEEDKEYINDEXTYPE.SEEDKEYALGO_VECV_01:
          // 1. Calculate the 2-byte key from the provided seed
          Uint8List keyArrayV1 = calculateSeedForVECV01(seed);

          // 2. Ensure the buffer is clean (optional but good practice)
          keyBuffer.fillRange(0, 32, 0);

          // 3. Copy the calculated key into the beginning of the keyBuffer
          // C# equivalent: Array.Copy(keyArrayV1, 0, key, 0, 2)
          if (keyArrayV1.length >= 2) {
            keyBuffer.setRange(0, 2, keyArrayV1.sublist(0, 2));
          } else {
            // If the calculation returns less than 2 bytes, copy what is available
            keyBuffer.setRange(0, keyArrayV1.length, keyArrayV1);
          }

          // 4. Set the number of bytes to 2
          numkeybytes = 2;
          break;
        case SEEDKEYINDEXTYPE.SEEDKEY_AMT_BS46_EXTD:
          // 1. Calculate the 8-byte key using the extended algorithm identifier
          // Note: Standardizing to camelCase for the Dart method name
          List<int> amtKeyExt = calculateSeedForAMTBS46(
            seed,
            "SEEDKEY_AMT_BS46_EXTD",
          );

          // 2. Reset the 32-byte buffer
          keyBuffer.fillRange(0, 32, 0);

          // 3. Copy the 8-byte result into the buffer
          if (amtKeyExt.length >= 8) {
            keyBuffer.setRange(0, 8, amtKeyExt.sublist(0, 8));
          } else {
            // Safety check in case the calculation returns a shorter array
            keyBuffer.setRange(0, amtKeyExt.length, amtKeyExt);
          }

          // 4. Update the byte count for the final return sublist
          numkeybytes = 8;
          break;
        case SEEDKEYINDEXTYPE.SEEDKEY_AMT_BS46_PROG:
          // 1. Call the calculation function with the seed and the algorithm identifier
          // Assumes CalculateSeedForAMT_BS46 returns a Uint8List
          List<int> amtKey = calculateSeedForAMTBS46(
            seed,
            "SEEDKEY_AMT_BS46_PROG",
          );

          // 2. Clear the buffer to ensure no legacy data remains
          keyBuffer.fillRange(0, 32, 0);

          // 3. Copy the result into keyBuffer (8 bytes)
          // setRange(targetStart, targetEnd, source)
          if (amtKey.length >= 8) {
            keyBuffer.setRange(0, 8, amtKey.sublist(0, 8));
          } else {
            // Safety fallback: copy whatever length was actually returned
            keyBuffer.setRange(0, amtKey.length, amtKey);
          }

          // 4. Set the output length
          numkeybytes = 8;
          break;
        case SEEDKEYINDEXTYPE.SEEDKEYALGO_VECV_AMT_BS6_01:
          // 1. Calculate the 8-byte key using the EXTD string as the secondary parameter
          // We use camelCase for the Dart method call
          List<int> amtKeyVECV = calculateSeedForAMTBS46(
            seed,
            "SEEDKEY_AMT_BS46_EXTD",
          );

          // 2. Clear the 32-byte buffer to prevent data leakage from previous switch cases
          keyBuffer.fillRange(0, 32, 0);

          // 3. Copy the 8-byte result into the keyBuffer
          // setRange(targetStart, targetEnd, source)
          if (amtKeyVECV.length >= 8) {
            keyBuffer.setRange(0, 8, amtKeyVECV.sublist(0, 8));
          } else {
            // Safety check: copy only what was returned if it's less than 8 bytes
            keyBuffer.setRange(0, amtKeyVECV.length, amtKeyVECV);
          }

          // 4. Set the byte count so the final sublist(0, numkeybytes) returns 8 bytes
          numkeybytes = 8;
          break;

        case SEEDKEYINDEXTYPE.ESC_07:
          // 1. Calculate the key using the seed and the "ESC" identifier
          // Assumes seedKeyForAMTBS4 returns a Uint8List (byte array)
          List<int> escKey = seedKeyForAMTBS4(seed, "ESC");

          // 2. Reset the 32-byte buffer to ensure a clean slate
          keyBuffer.fillRange(0, 32, 0);

          // 3. Copy the result into the keyBuffer (targeting 4 bytes)
          // We use Math.min logic to prevent RangeErrors if escKey is shorter than 4
          int copyLength = escKey.length < 4 ? escKey.length : 4;
          keyBuffer.setRange(0, copyLength, escKey.sublist(0, copyLength));

          // 4. Set the byte count to 4 for the final return
          numkeybytes = 4;
          break;
        case SEEDKEYINDEXTYPE.EBS_01:
          // 1. Calculate the key using the seed and the "EBS" algorithm identifier
          List<int> ebsKey = seedKeyForAMTBS4(seed, "EBS");

          // 2. Reset the 32-byte buffer
          keyBuffer.fillRange(0, 32, 0);

          // 3. Copy the result into the keyBuffer (targeting 4 bytes)
          int copyLenEbs = ebsKey.length < 4 ? ebsKey.length : 4;
          keyBuffer.setRange(0, copyLenEbs, ebsKey.sublist(0, copyLenEbs));

          // 4. Set the final byte count
          numkeybytes = 4;
          break;
        case SEEDKEYINDEXTYPE.SEEDKEYALGO_ADVANTEK_KESENS:
          Uint8List cal = Uint8List(4);
          List<int> xor = [0xD3, 0x52, 0x23, 0x31];
          for (int i = 0; i < 4; i++) cal[i] = seed[i] ^ xor[i];
          keyBuffer[0] = (((cal[1] & 0x7F) << 2) | (cal[2] >> 4)) & 0xFF;
          keyBuffer[1] = (((cal[0] & 0xEC) >> 2) | (cal[1] & 0x7E)) & 0xFF;
          keyBuffer[2] = (((cal[3] & 0xF0) >> 4) | (cal[0] & 0x2C)) & 0xFF;
          keyBuffer[3] = (((cal[2] & 0x0F) << 4) | (cal[3] & 0x7D)) & 0xFF;
          numkeybytes = 4;
          break;

        default:
          break;
      }

      return {
        "status": 0,
        "numKeyBytes": numkeybytes,
        "key": keyBuffer.sublist(0, numkeybytes),
      };
    } catch (e) {
      return {"status": -1, "numKeyBytes": 0, "key": Uint8List(0)};
    }
  }

  int _bytesToUint32(Uint8List bytes) {
    return ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) &
        0xFFFFFFFF;
  }

  Uint8List _uint32ToBytes(int value) {
    Uint8List b = Uint8List(4);
    b[0] = (value >> 24) & 0xFF;
    b[1] = (value >> 16) & 0xFF;
    b[2] = (value >> 8) & 0xFF;
    b[3] = value & 0xFF;
    return b;
  }

  String byteArrayToHexString(List<int> bytes) {
    return bytes
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join('')
        .toUpperCase();
  }
}

// Converts Uint8List to hex string for debugging
String byteArrayToString(Uint8List ba) {
  return ba.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
}

Uint8List getHash(Uint8List seed, String seedKey) {
  // create a ripemd160 object
  Uint8List sSeed = Uint8List(16);
  final RIPEMD160Digest r160 = RIPEMD160Digest();

  switch (seedKey) {
    case "BAJAJ_EMS_SECURITY":
      sSeed = hexToBytes("01AC6BD69ECDF74CBC172AB7F9D3CEA7");
      break;
    case "BAJAJ_M17_SECURITY":
      sSeed = hexToBytes("6BBECD8B95518DEA1320C0218203603E");
      break;
    case "KOEL_AUTO_BS4":
    case "KOEL_CPCB4_MID_HP_ECU":
    case "KOEL_BOSCH_BS6":
      sSeed = hexToBytes("15FBED0C4AFCF8770385D4475BFB9F35");
      break;
    case "Sanitas_BOSCH_BS6_PROD":
    case "SML_BOSCH_BS6_PROD":
      sSeed = hexToBytes("F633E29B600729855EEB398C199BBE88");
      break;
    case "KOEL_CPCB4_HIGH_HP_ECU":
      sSeed = hexToBytes("8CD11C59ED4425798E05E04133EB2903");
      break;
    case "KOEL_CPCB4_LOW_HP_ECU":
    case "FLASH_KOEL_BOSCH_F6_CPCB4":
      sSeed = hexToBytes("1D61F1BCB3E83A7284E8BF2981DE7ED7");
      break;
    case "SIMPSON_MDCS162_SECURITY":
      sSeed = hexToBytes("81C6EBEC28BFC4A625374737664D4042");
      break;
    case "SIMPSON_MD1CC878_SECURITY":
      sSeed = hexToBytes("5C4062143A40C9B05C7E7F04DB2C6777");
      break;
    case "RE_SEEDKEY_EPM44":
      sSeed = hexToBytes("13A120A0FE9EC178ADEB179F9E5CC130");
      break;
    case "GREAVES_LIGIER_BOSCH_PV":
      sSeed = hexToBytes("48BEF1BBDE5D87F7DD5C85C40427C4F7");
      break;
    case "GREAVES_POWER_BOSCH_CPCB4":
      sSeed = hexToBytes("064189772684358995E10278A4450F8B");
      break;
    case "TATA_CPCB4_SEC":
      sSeed = hexToBytes("F61A207E7331B90B029C0DF626B12161");
      break;
  }

  // Mimic C# Buffer.BlockCopy: Concatenate sSeed + seed
  // final myByte = new byte[s_seed.Length + seed.Length];
  final Uint8List myByte = Uint8List(sSeed.length + seed.length);

  // sSeed at the start
  myByte.setRange(0, sSeed.length, sSeed);
  // seed immediately after
  myByte.setRange(sSeed.length, myByte.length, seed);

  // Compute the hash
  // byte[] encrypted = r160.ComputeHash(myByte);
  return r160.process(myByte);
}

// Helper to mimic HexStringToByteArray
Uint8List hexToBytes(String hexStr) {
  return Uint8List.fromList(hex.decode(hexStr.replaceAll(' ', '')));
}

List<int> hexStringToByteArray(String hex) {
  List<int> result = [];
  for (int i = 0; i < hex.length; i += 2) {
    result.add(int.parse(hex.substring(i, i + 2), radix: 16));
  }
  return result;
}

List<int> encrypt(
  String clearText,
  String secretKey,
  String keyFormat,
  String initVector,
) {
  try {
    List<int> byteKey;

    if (keyFormat == "STRING") {
      var keyBytes = Uint8List.fromList(
        secretKey.padRight(16, '\x00').codeUnits,
      );

      if (keyBytes.length > 16) {
        byteKey = keyBytes.sublist(0, 16);
      } else {
        byteKey = keyBytes;
      }
    } else {
      byteKey = hexStringToByteArray(secretKey);
    }

    List<int> byteIV = hexStringToByteArray(initVector);
    List<int> byteText = hexStringToByteArray(clearText);

    final cipher = PaddedBlockCipher("AES/CBC/PKCS7");

    cipher.init(
      true,
      PaddedBlockCipherParameters(
        ParametersWithIV(
          KeyParameter(Uint8List.fromList(byteKey)),
          Uint8List.fromList(byteIV),
        ),
        null,
      ),
    );

    Uint8List encrypted = cipher.process(Uint8List.fromList(byteText));

    if (encrypted.length >= 16) {
      encrypted = encrypted.sublist(0, 16);
    }

    return encrypted;
  } catch (e) {
    return [0, 0, 0];
  }
}

List<int> calculateKeyUsingAes128(List<int> data, List<int> key, List<int> iv) {
  try {
    // Zero padding manually
    int blockSize = 16;
    int padding = blockSize - (data.length % blockSize);

    if (padding != blockSize) {
      data = [...data, ...List.filled(padding, 0)];
    }

    final cipher = CBCBlockCipher(AESEngine());

    cipher.init(
      true, // encryption
      ParametersWithIV(
        KeyParameter(Uint8List.fromList(key)),
        Uint8List.fromList(iv),
      ),
    );

    Uint8List input = Uint8List.fromList(data);
    Uint8List output = Uint8List(input.length);

    for (int offset = 0; offset < input.length; offset += blockSize) {
      cipher.processBlock(input, offset, output, offset);
    }

    return output;
  } catch (e) {
    return [];
  }
}

List<int> performCryptography(List<int> data, BlockCipher cipher) {
  try {
    int blockSize = cipher.blockSize;

    Uint8List input = Uint8List.fromList(data);
    Uint8List output = Uint8List(input.length);

    for (int offset = 0; offset < input.length; offset += blockSize) {
      cipher.processBlock(input, offset, output, offset);
    }

    return output;
  } catch (e) {
    return [];
  }
}

int getDashboardKey(int seed, int mask) {
  int key = 0;

  if (seed < 858953459) {
    key = ((seed % 5) * seed) + (mask % 7);
  } else {
    if (seed <= 1715986918) {
      key = ((seed % 3) * seed) + (mask % 17);
    } else {
      if (seed <= 2576850387) {
        key = seed + (seed % (mask + 11));
      } else {
        if (seed <= 3434973735) {
          key = ((seed % 27) * mask) + seed + 7;
        } else {
          key = mask * ((seed % 227) + 1);
        }
      }
    }
  }

  // ensure 32-bit unsigned result
  return key & 0xFFFFFFFF;
}

List<int> calculateKeyForABS(List<int> actualSeed) {
  const int DELTA = 0x9E3779B9;

  int y, calcKey, hiddenSeed, sum, rounds, len;
  List<int> seed = List.filled(2, 0);
  List<int> constKey = List.filled(4, 0);

  int p, e;

  len = 2;
  rounds = 6 + (52 ~/ len);
  sum = 0;
  hiddenSeed = 0x544F4D49;

  // reverse seed like C#
  actualSeed = actualSeed.reversed.toList();

  seed[0] = bytesToUint32(actualSeed, 0);
  seed[1] = hiddenSeed;

  constKey[0] = 0xB5A01EF2;
  constKey[1] = 0x53ACD2F9;
  constKey[2] = 0x2340E321;
  constKey[3] = 0x63F9DB10;

  calcKey = seed[len - 1];

  do {
    sum = (sum + DELTA) & 0xFFFFFFFF;
    e = (sum >> 2) & 3;

    for (p = 0; p < (len - 1); p++) {
      y = seed[p + 1];
      seed[p] = (seed[p] + mx(calcKey, y, sum, p, e, constKey)) & 0xFFFFFFFF;
      calcKey = seed[p];
    }

    y = seed[0];
    seed[len - 1] =
        (seed[len - 1] + mx(calcKey, y, sum, len - 1, e, constKey)) &
        0xFFFFFFFF;

    calcKey = seed[len - 1];
  } while (--rounds != 0);

  List<int> key = uint32ToBytes(calcKey);
  return key.reversed.toList();
}

int mx(int calcKey, int y, int sum, int p, int e, List<int> constKey) {
  return ((((calcKey >> 5) ^ (y << 2)) +
          (((y >> 3) ^ (calcKey << 4)) ^ (sum ^ y)) +
          (constKey[(p & 3) ^ e] ^ calcKey)) &
      0xFFFFFFFF);
}

int bytesToUint32(List<int> bytes, int offset) {
  return ((bytes[offset] << 24) |
          (bytes[offset + 1] << 16) |
          (bytes[offset + 2] << 8) |
          bytes[offset + 3]) &
      0xFFFFFFFF;
}

List<int> uint32ToBytes(int value) {
  return [
    (value >> 24) & 0xFF,
    (value >> 16) & 0xFF,
    (value >> 8) & 0xFF,
    value & 0xFF,
  ];
}

List<int> calKeyForTFT(List<int> seed) {
  const int constant1 = 0x5FD63801;
  const int constant2 = 0x6179CC5D;
  const int constant3 = 0xBCAA1E23;

  // Reverse seed like C#
  seed = seed.reversed.toList();

  int seedVal = bytesToUint32(seed, 0);

  int key = (seedVal + constant1) & 0xFFFFFFFF;
  key = (key ^ constant2) & 0xFFFFFFFF;
  key = (key - constant3) & 0xFFFFFFFF;

  List<int> keyArray = uint32ToBytes(key);

  return keyArray.reversed.toList();
}

List<int>? getREKey(int s, int ek) {
  try {
    // Convert everything to BigInt for safe 64-bit arithmetic
    BigInt sBig = BigInt.from(s) & BigInt.from(0xFFFFFFFF);
    BigInt ekBig = BigInt.parse(ek.toRadixString(16), radix: 16);

    BigInt revS = BigInt.from(reverseBits32(s));
    BigInt notS = (~sBig) & BigInt.from(0xFFFFFFFF);

    BigInt rotL14S =
        ((sBig << 14) | (sBig >> (32 - 14))) & BigInt.from(0xFFFFFFFF);
    BigInt rotR10S =
        ((sBig >> 10) | (sBig << (32 - 10))) & BigInt.from(0xFFFFFFFF);
    // ignore: unused_local_variable
    BigInt revRotR10S = BigInt.from(reverseBits32(rotR10S.toInt()));

    BigInt notEK = (~ekBig) & BigInt.parse("FFFFFFFFFFFFFFFF", radix: 16);
    BigInt revEK = BigInt.from(reverseBits64(ek));

    // Build concatenated byte array
    String bHex =
        sBig.toRadixString(16).padLeft(8, '0') +
        ekBig.toRadixString(16).padLeft(16, '0') +
        revS.toRadixString(16).padLeft(8, '0') +
        notEK.toRadixString(16).padLeft(16, '0') +
        rotL14S.toRadixString(16).padLeft(8, '0') +
        revEK.toRadixString(16).padLeft(16, '0') +
        notS.toRadixString(16).padLeft(8, '0');

    List<int> bArray = hexStringToBytes(bHex).reversed.toList();

    // RIPEMD160 hash
    RIPEMD160Digest ripemd = RIPEMD160Digest();
    ripemd.update(Uint8List.fromList(bArray), 0, bArray.length);
    Uint8List d = Uint8List(ripemd.digestSize);
    ripemd.doFinal(d, 0);

    List<int> revD = d.reversed.toList();
    String dBin = revD.map((b) => b.toRadixString(2).padLeft(8, '0')).join();

    // Extract bits for key
    List<int> positions = [
      19,
      74,
      59,
      78,
      0,
      26,
      89,
      77,
      144,
      107,
      47,
      134,
      61,
      88,
      58,
      135,
      121,
      95,
      29,
      158,
      81,
      54,
      70,
      115,
      46,
      3,
      44,
      123,
      39,
      157,
      30,
      90,
    ];

    String keyBits = positions.map((i) => dBin[i]).join();
    keyBits = keyBits.split('').reversed.join();

    int k = int.parse(keyBits, radix: 2);
    return uint32ToBytes(k).reversed.toList();
  } catch (e) {
    print("❌ getREKey error: $e");
    return null;
  }
}

int reverseBits32(int x) {
  int r = 0;
  for (int i = 0; i < 32; i++) {
    r |= ((x >> i) & 1) << (31 - i);
  }
  return r & 0xFFFFFFFF;
}

int reverseBits64(int x) {
  int r = 0;
  for (int i = 0; i < 64; i++) {
    r |= ((x >> i) & 1) << (63 - i);
  }
  return r & 0xFFFFFFFFFFFFFFFF;
}

List<int> hexStringToBytes(String hex) {
  hex = hex.replaceAll(RegExp(r'[^0-9A-Fa-f]'), '');
  List<int> result = [];
  for (int i = 0; i < hex.length; i += 2) {
    result.add(int.parse(hex.substring(i, i + 2), radix: 16));
  }
  return result;
}

List<int> generateKeyForMonalisa(int seed, int mask) {
  int rotateLeft8(int value, int count) {
    return ((value << count) | (value >> (8 - count))) & 0xFF;
  }

  // --- Byte 1 ---
  int rotateVal1 = (seed & 0x00FF0000) >> 16;
  int rotateBy1 = mask & 0x07;
  int rotateResult1 = rotateLeft8(rotateVal1, rotateBy1);
  int nibbleVal1 = mask & 0x0F;
  if (nibbleVal1 >= 0x08) rotateResult1 = (~rotateResult1) & 0xFF;
  int xorWith1 = (mask & 0xFF000000) >> 24;
  int xorResult1 = rotateResult1 ^ xorWith1;

  // --- Byte 2 ---
  int rotateVal2 = seed & 0x000000FF;
  int rotateBy2 = (mask & 0x07000000) >> 24;
  int rotateResult2 = rotateLeft8(rotateVal2, rotateBy2);
  int nibbleVal2 = (mask & 0x0F000000) >> 24;
  if (nibbleVal2 >= 0x08) rotateResult2 = (~rotateResult2) & 0xFF;
  int xorWith2 = (mask & 0x00FF0000) >> 16;
  int xorResult2 = rotateResult2 ^ xorWith2;

  // --- Byte 3 ---
  int rotateVal3 = (seed & 0xFF000000) >> 24;
  int rotateBy3 = (mask & 0x0700) >> 8;
  int rotateResult3 = rotateLeft8(rotateVal3, rotateBy3);
  int nibbleVal3 = (mask & 0x0F00) >> 8;
  if (nibbleVal3 >= 0x08) rotateResult3 = (~rotateResult3) & 0xFF;
  int xorWith3 = (mask & 0xFF00) >> 8;
  int xorResult3 = rotateResult3 ^ xorWith3;

  // --- Byte 4 ---
  int rotateVal4 = (seed & 0xFF00) >> 8;
  int rotateBy4 = (mask & 0x070000) >> 16;
  int rotateResult4 = rotateLeft8(rotateVal4, rotateBy4);
  int nibbleVal4 = (mask & 0x0F0000) >> 16;
  if (nibbleVal4 >= 0x08) rotateResult4 = (~rotateResult4) & 0xFF;
  int xorWith4 = mask & 0xFF;
  int xorResult4 = rotateResult4 ^ xorWith4;

  // Combine bytes
  int key1 =
      ((xorResult1 << 24) |
          (xorResult2 << 16) |
          (xorResult3 << 8) |
          xorResult4) &
      0xFFFFFFFF;

  // Convert to byte array and reverse
  List<int> key = [
    (key1 >> 24) & 0xFF,
    (key1 >> 16) & 0xFF,
    (key1 >> 8) & 0xFF,
    key1 & 0xFF,
  ].reversed.toList();

  return key;
}

Uint8List calculateSeedForVECV01(Uint8List seedArray) {
  try {
    const int P = 2869;
    const int Q = 52143;
    const int R = 3740;
    const int S = 42301;

    // Convert seed array to hex then parse (matching C# ByteArrayToString)
    String hex = seedArray
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();
    int mx = int.parse(hex, radix: 16) & 0xFFFF; // Ensure 16-bit initial value

    for (int i = 1; i <= 50; i++) {
      // NX = (UInt16)(P * (int)MX - Q);
      int nx = (P * mx - Q) & 0xFFFF;
      // MX = (UInt16)(NX ^ S);
      mx = (nx ^ S) & 0xFFFF;
      // MX = (UInt16)(MX % 65536); -> Redundant due to & 0xFFFF
    }

    // LX = (UInt16)(65536 - MX);
    int lx = (65536 - mx) & 0xFFFF;

    // key = (UInt16)(LX ^ S);
    int key = (lx ^ S) & 0xFFFF;
    // key = (UInt16)(key + R);
    key = (key + R) & 0xFFFF;

    // BitConverter.GetBytes + Array.Reverse (Big Endian)
    Uint8List keyArray = Uint8List(2);
    keyArray[0] = (key >> 8) & 0xFF;
    keyArray[1] = key & 0xFF;

    return keyArray;
  } catch (e) {
    // Return a 2-byte zero array instead of empty list to prevent RangeError
    return Uint8List(2);
  }
}

List<int> calculateSeedForAMTBS46(List<int> seedKey, String mode) {
  // Algorithm parameters
  List<int> para;
  if (mode == "SEEDKEY_AMT_BS46_PROG") {
    para = [0xC61E70E0, 0xAEECA97A, 0xA36F4397, 0xA5A23B39, 0x00000040];
  } else {
    para = [0x59F24A44, 0xFC5B578D, 0xF1DCEFAA, 0x3878149B, 0x00000040];
  }

  int v0 =
      ((seedKey[0] << 24) |
          (seedKey[1] << 16) |
          (seedKey[2] << 8) |
          seedKey[3]) &
      0xFFFFFFFF;
  int v1 =
      ((seedKey[4] << 24) |
          (seedKey[5] << 16) |
          (seedKey[6] << 8) |
          seedKey[7]) &
      0xFFFFFFFF;

  int sum = 0;
  int noOfRounds = para[4];

  for (int i = 0; i < noOfRounds; i++) {
    v0 =
        (v0 + ((((v1 << 4) & 0xFFFFFFFF) ^ (v1 >> 5)) + v1) ^
            (sum + para[sum & 3])) &
        0xFFFFFFFF;
    sum = (sum + 0x9E3779B9) & 0xFFFFFFFF;
    v1 =
        (v1 + ((((v0 << 4) & 0xFFFFFFFF) ^ (v0 >> 5)) + v0) ^
            (sum + para[(sum >> 11) & 3])) &
        0xFFFFFFFF;
  }

  // Write back v0 and v1 into seedKey array (big-endian)
  seedKey[0] = (v0 >> 24) & 0xFF;
  seedKey[1] = (v0 >> 16) & 0xFF;
  seedKey[2] = (v0 >> 8) & 0xFF;
  seedKey[3] = v0 & 0xFF;

  seedKey[4] = (v1 >> 24) & 0xFF;
  seedKey[5] = (v1 >> 16) & 0xFF;
  seedKey[6] = (v1 >> 8) & 0xFF;
  seedKey[7] = v1 & 0xFF;

  return seedKey;
}

List<int> seedKeyForAMTBS4(List<int> seedArray, String ecu) {
  int p1 = 0;
  int p2 = 0;

  if (ecu == "EBS") {
    p1 = 0x24669CC3;
    p2 = 0x98672EE1;
  } else {
    p1 = 0x2B61E547;
    p2 = 0x75EC6D43;
  }

  // Reverse seed array (big-endian)
  List<int> reversedSeed = List.from(seedArray.reversed);
  int seed =
      (reversedSeed[0] << 24) |
      (reversedSeed[1] << 16) |
      (reversedSeed[2] << 8) |
      reversedSeed[3];

  // High and Low words
  int KH1 = (seed >> 16) & 0xFFFF;
  int KL1 = seed & 0xFFFF;
  int KH2 = 0;
  int KL2 = 0;

  for (int i = 0; i < 5; i++) {
    KH2 = KH1 ^ (~KL1 & 0xFFFF);
    KL2 = ((((p1 >> 16) & 0xFFFF) * KL1 + (p1 & 0xFFFF)) & 0xFFFF) ^ KH1;
    KH1 = (KH2 >> 1) ^ ((p2 >> 16) & 0xFFFF);
    KL1 = KL2 ^ (p2 & 0xFFFF);
  }

  int key = ((KH2 << 16) | KL2) & 0xFFFFFFFF;

  // Convert to byte array (big-endian)
  List<int> keyArray = [
    (key >> 24) & 0xFF,
    (key >> 16) & 0xFF,
    (key >> 8) & 0xFF,
    key & 0xFF,
  ];

  return keyArray;
}

int rotateLeft(int rotateVal, int rotateBy) {
  // Ensure we only work with 8-bit values
  rotateVal &= 0xFF;
  rotateBy &= 0x07; // rotation for 8-bit, max 7

  int result = ((rotateVal << rotateBy) | (rotateVal >> (8 - rotateBy))) & 0xFF;
  return result;
}

String stringReverse(String s) {
  return s.split('').reversed.join('');
}
