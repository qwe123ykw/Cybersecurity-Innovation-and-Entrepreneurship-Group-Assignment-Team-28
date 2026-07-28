import struct

# ==========================================
# 1. 你的作业原始数据 (Raw Hex)
# ==========================================
# 你可以将其替换为你从浏览器获取的任何交易的 hex
RAW_HEX = (
    "0200000000010176fa89358bf10fae026590b74e889e19240332b52a8cf0f4ca9763cc014df88e"
    "0000000000fdffffff02818b040000000000160014c75ec0528b50178d901b713f112a37ac16"
    "7c4bb1a086010000000000160014c8c43f9b09e2aadeb3fc1d200da042443bfd3b9002473044"
    "0220259d7993fc6d33bc6a7e529a921e83121ad55a55db187b2aa21a80139afc757902204f36"
    "277a7048397b2d2cf2d204f4517c5a2a5e815be2b623eaaab79936aefda70121033fce19b0d4"
    "11f69c75d77ef355153c2d751789ad37dd4cd5100a91d5ef2435c01a360200"
)

# ==========================================
# 2. Opcode 对照表 (用于 script 分析)
# ==========================================
OPCODES = {
    "00": "OP_0",
    "4c": "OP_PUSHDATA1",
    "4d": "OP_PUSHDATA2",
    "4e": "OP_PUSHDATA4",
    "51": "OP_1",
    "52": "OP_2",
    "76": "OP_DUP",
    "87": "OP_EQUAL",
    "88": "OP_EQUALVERIFY",
    "a9": "OP_HASH160",
    "ac": "OP_CHECKSIG",
    "ae": "OP_CHECKMULTISIG",
    "b0": "OP_CHECKLOCKTIMEVERIFY",
    "b1": "OP_CHECKSEQUENCEVERIFY"
}

def parse_varint(hex_str, index):
    """解析比特币的变长整数 (VarInt)"""
    first_byte = int(hex_str[index:index+2], 16)
    if first_byte < 0xfd:
        return first_byte, index + 2
    elif first_byte == 0xfd:
        return int(hex_str[index+2:index+6], 16), index + 6
    elif first_byte == 0xfe:
        return int(hex_str[index+2:index+10], 16), index + 10
    else:
        return int(hex_str[index+2:index+18], 16), index + 18

def parse_script(hex_str, script_hex):
    """解析并翻译 Script 字节为 Opcode"""
    print(f"    [Script Hex]: {script_hex}")
    print("    [Script ASM / Opcode Call]: ", end="")
    
    i = 0
    while i < len(script_hex):
        op_byte = script_hex[i:i+2]
        # 判断是不是数据推送
        val = int(op_byte, 16)
        if 0x01 <= val <= 0x4b: # 0x01 到 0x4b 代表推送 N 个字节
            length = val
            data = script_hex[i+2:i+2+(length*2)]
            print(f"OP_PUSHBYTES_{length}({data[:8]}...) ", end="")
            i += 2 + (length * 2)
        elif op_byte in OPCODES:
            print(f"{OPCODES[op_byte]} ", end="")
            i += 2
        else:
            print(f"UNKNOWN_OP({op_byte}) ", end="")
            i += 2
    print("\n")

# ==========================================
# 3. 交易解析主程序
# ==========================================
def parse_transaction(hex_data):
    print("=" * 50)
    print("开始解析比特币交易数据...")
    print("=" * 50)

    idx = 0
    
    # 1. 解析版本号 (Version)
    version_hex = hex_data[idx:idx+8]
    version = int(version_hex, 16)
    print(f"[1] Version (版本号): 0x{version_hex} -> {version}")
    idx += 8

    # 2. 检查是否为 SegWit (隔离见证) 交易
    segwit_marker = hex_data[idx:idx+2]
    segwit_flag = hex_data[idx+2:idx+4]
    is_segwit = (segwit_marker == "00" and segwit_flag == "01")
    
    if is_segwit:
        print("[2] SegWit 标志: 检测到 0001 (这是一笔隔离见证交易)")
        idx += 4
    else:
        print("[2] 非 SegWit 标准交易")

    # 3. 解析输入数量 (Input Count)
    input_count, idx = parse_varint(hex_data, idx)
    print(f"[3] Input Count (输入数量): {input_count}")

    # 4. 循环解析每个输入 (Inputs)
    for i in range(input_count):
        print(f"\n  --- Input #{i} ---")
        # Previous Tx Hash
        prev_hash_hex = hex_data[idx:idx+64]
        print(f"    Previous Tx Hash: {prev_hash_hex}")
        idx += 64

        # Output Index
        out_index_hex = hex_data[idx:idx+8]
        out_index = int(out_index_hex, 16)
        print(f"    Output Index: 0x{out_index_hex} -> {out_index}")
        idx += 8

        # Unlocking Script (SegWit 交易这里通常是空的 00)
        script_sig_len, idx = parse_varint(hex_data, idx)
        print(f"    ScriptSig Length: {script_sig_len}")
        if script_sig_len > 0:
            script_sig_hex = hex_data[idx:idx+(script_sig_len*2)]
            print(f"    ScriptSig Hex: {script_sig_hex}")
            parse_script(hex_data, script_sig_hex)
            idx += script_sig_len * 2

        # Sequence
        seq_hex = hex_data[idx:idx+8]
        seq = int(seq_hex, 16)
        print(f"    Sequence: 0x{seq_hex} -> {seq}")
        idx += 8

    # 5. 解析输出数量 (Output Count)
    output_count, idx = parse_varint(hex_data, idx)
    print(f"\n[4] Output Count (输出数量): {output_count}")

    # 6. 循环解析每个输出 (Outputs) 
    for i in range(output_count):
        print(f"\n  --- Output #{i} ---")
        # Amount (金额，8字节，单位是聪)
        amount_hex = hex_data[idx:idx+16]
        # 使用 struct 进行小端序到整数的转换
        amount = struct.unpack("<Q", bytes.fromhex(amount_hex))[0]
        print(f"    Amount (Satoshis): {amount} (即 {amount / 100000000} BTC)")
        idx += 16

        # Locking Script (锁定脚本)
        script_pubkey_len, idx = parse_varint(hex_data, idx)
        print(f"    ScriptPubKey Length: {script_pubkey_len}")
        if script_pubkey_len > 0:
            script_pubkey_hex = hex_data[idx:idx+(script_pubkey_len*2)]
            print(f"    ScriptPubKey Hex: {script_pubkey_hex}")
            
            # 执行你的作业要求：逐字节分析脚本！
            parse_script(hex_data, script_pubkey_hex)
            idx += script_pubkey_len * 2

    # 7. 解析 Witness (SegWit 签名数据)
    if is_segwit:
        print("\n[5] Witness (隔离见证数据 / 解锁签名):")
        # 每一个输入都会对应一个 Witness 数据
        for i in range(input_count):
            # 解析 Witness 里的数据项数量
            witness_items, idx = parse_varint(hex_data, idx)
            print(f"  Input #{i} Witness Items Count: {witness_items}")
            
            for j in range(witness_items):
                witness_data_len, idx = parse_varint(hex_data, idx)
                witness_data = hex_data[idx:idx+(witness_data_len*2)]
                print(f"    Witness Item {j} (Length {witness_data_len}): {witness_data}")
                
                # 作业要求：这里通常是签名(Signature)和公钥(Public Key)
                if witness_data_len == 71 or witness_data_len == 72:
                    print("      -> 这是 [DER Signature (签名)]")
                elif witness_data_len == 33:
                    print("      -> 这是 [Compressed Public Key (压缩公钥)]")
                    
                idx += witness_data_len * 2

    # 8. 解析锁定时间 (Locktime)
    locktime_hex = hex_data[idx:idx+8]
    locktime = int(locktime_hex, 16)
    print(f"\n[6] Locktime (锁定时间): 0x{locktime_hex} -> {locktime}")

    print("=" * 50)
    print("解析完成！")
    print("=" * 50)

if __name__ == "__main__":
    parse_transaction(RAW_HEX)