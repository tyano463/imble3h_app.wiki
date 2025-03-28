- [imble3h_tx.zip](https://github.com/user-attachments/files/19496665/imble3h_tx.zip)
- [test_hogp_1st.zip](https://github.com/user-attachments/files/19496670/test_hogp_1st.zip)
- [test_hogp_250324_for_usb.zip](https://github.com/user-attachments/files/19496671/test_hogp_250324_for_usb.zip)
- [test_hogp_250326_hispeed.zip](https://github.com/user-attachments/files/19496672/test_hogp_250326_hispeed.zip)
- [test_hogp_250327_1200baud.zip](https://github.com/user-attachments/files/19496673/test_hogp_250327_1200baud.zip)
- [test_hogp_keyboard.zip](https://github.com/user-attachments/files/19502011/test_hogp_keyboard.zip)
- [test_hogp_keyboard_2nd.zip](https://github.com/user-attachments/files/19502012/test_hogp_keyboard_2nd.zip)
- [test_hogp_keyboard_3rd.zip](https://github.com/user-attachments/files/19502013/test_hogp_keyboard_3rd.zip)

<details>
<summary>continuous_test.ttl</summary>

```ttl
connect '/C=5'

sendln "rprm"
wait "DSWR"

for i 5 1
    int2str valstr i
    sprintf2 ss "## %s" valstr
    sendln ss
    pause 1 
next


cnt = 1
while 1
    sprintf2 ss "%03X" cnt
    str2code vall ss
    v1 = vall / (256 * 256)
    v2 = vall / (256)
    v3 = vall % 256
    sendbinary 84 88 68 65 13 10 v1 v2 v3 10 10 0
    pause 1
    cnt = cnt + 1
    cnt = cnt % (256 * 256 * 256)
endwhile

```

</details>


<details>
<summary>check.py</summary>

```python
#!/usr/bin/env python3

import sys
import os

argv = sys.argv

def usage():
    f = os.path.basename(__file__)
    s = f"""usage:
    {f} [target file]
"""
    print(s, end="") 
    
def check(path):
    f = open(path)
    a = 1
    linenum = 1
    err = False
    for line in f:
        hex_dump = " ".join(f"{ord(c):02x}" for c in line)
        if (a % 2) == 1:
            h = format(int((a + 1)/ 2) % 0x1000, "03X") + "\n"
            hex_dump = hex_dump + f" h:{h} a:{a:x}"
            err = (line != h)
        else:
            err = (line != '\n')
        if err:
            print(f"# Error at {linenum}: {line}hex:{hex_dump}")
        a = (a + 1) % 0x2000
        linenum = linenum + 1

    print(f"{linenum / 2} times check done")

def f_from_arg():    
    global argv
    if len(argv) < 2:
        return None
    if not os.path.exists(argv[1]):
        return None
    return argv[1]

def main():
    f = f_from_arg()
    if not f:
        usage()
        exit()   

    check(f)

if __name__ == "__main__":
    main()

```

</details>

<details>
<summary>check_android.py</summary>

```python
#!/usr/bin/env python3

import sys
import os

argv = sys.argv

def usage():
    f = os.path.basename(__file__)
    s = f"""usage:
    {f} [target file]
"""
    print(s, end="") 
    
def fullwidth_to_halfwidth(text):
    fullwidth = "０１２３４５６７８９ＡＢＣＤＥＦＧＨＩＪＫＬＭＮＯＰＱＲＳＴＵＶＷＸＹＺａｂｃｄｅｆｇｈｉｊｋｌｍｎｏｐｑｒｓｔｕｖｗｘｙｚ"
    halfwidth = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

    translation_table = str.maketrans(fullwidth, halfwidth)

    return text.translate(translation_table)

def check(path):
    f = open(path)
    a = 1
    linenum = 1
    err = False
    for line in f:
        line = fullwidth_to_halfwidth(line)
        hex_dump = " ".join(f"{ord(c):02x}" for c in line)
        h = format(int(a) % 0x1000, "03X") + "\n"
        hex_dump = hex_dump + f" h:{h} a:{a:x}"
        err = (line != h)
        if err:
            print(f"# Error at {linenum}: {line}hex:{hex_dump}")
        a = (a + 1) % 0x1000
        linenum = linenum + 1

    print(f"{linenum} times check done")

def f_from_arg():    
    global argv
    if len(argv) < 2:
        return None
    if not os.path.exists(argv[1]):
        return None
    return argv[1]

def main():
    f = f_from_arg()
    if not f:
        usage()
        exit()   

    check(f)

if __name__ == "__main__":
    main()

```
</details>

<details>
<summary>check_usb.py</summary>

```python
#!/usr/bin/env python3

import sys
import os
import pyshark

argv = sys.argv

def usage():
    f = os.path.basename(__file__)
    s = f"""usage:
    {f} [wireshark packet file]
"""
    print(s, end="")

def arg_check():
    global argv

    if len(argv) < 2:
        return None
    return os.path.exists(argv[1])

g_cnt = 1
def check_bytes(tx_bytes, cnt):
    global g_cnt
    if not 0 in tx_bytes:
        return cnt
    s_cnt = format(cnt, '03X')
    expect = 'TXDA\r\n' + s_cnt + '\n\n'
    error_occur = False
    for i, char in enumerate(expect):
        error_occur = error_occur | (ord(char) != tx_bytes[i])
    
    if error_occur:
        s_err = " ".join([f'{byte:02X}' for byte in tx_bytes])
        print(f"cnt:{cnt} s_cnt:{s_cnt} tx:{s_err}")
    
    index_of_zero = next((i for i, value in enumerate(tx_bytes) if value == 0), None)

    if index_of_zero is not None:
        tx_bytes[:] = tx_bytes[index_of_zero + 1:] 
    else:
        print("not found")

    g_cnt = g_cnt + 1
    cnt = cnt + 1
    cnt = cnt % 0x1000
    return cnt


def analyze(fpath):
    cnt = 1
    tx_bytes = []

    cap = pyshark.FileCapture(fpath, display_filter='usb.src==host && ftdi-ft')
    first = True
    for packet in cap:
        if not hasattr(packet, 'ftdi-ft'):
            continue
        ftdi = getattr(packet, 'ftdi-ft')

        if not hasattr(ftdi, 'if_a_tx_payload'):
            continue
        tx_payload = getattr(ftdi, 'if_a_tx_payload')
        s_bytes = tx_payload.split(':')
        tx_bytes.extend([int(byte, 16) for byte in s_bytes])
        if first:
            if 0x54 in tx_bytes:
                index = tx_bytes.index(0x54)
                tx_bytes = tx_bytes[index:] 
                cnt = check_bytes(tx_bytes, cnt)
                first = False
            else:
                pass
        else:
            cnt = check_bytes(tx_bytes, cnt)

    print(f"{g_cnt} times check done")

def main():
    if not arg_check():
        usage()
        exit()
    analyze(argv[1])

if __name__ == "__main__":
    main()

```
</details>