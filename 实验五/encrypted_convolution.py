"""
全同态加密（FHE）密文卷积实验
==========================================================
实验目标：
  使用 TenSEAL（基于 Microsoft SEAL 的 CKKS 同态加密方案），
  在加密域中完成单通道 4×4 输入与 3×3 卷积核的卷积运算，
  并验证密文计算结果与明文计算结果一致。

参数配置：
  - 输入矩阵：4×4（单通道）
  - 卷积核：3×3
  - 步长（stride）：1
  - 填充（padding）：0
  - 输出尺寸：(4-3)/1+1 × (4-3)/1+1 = 2×2

技术方案：
  采用 im2col 将卷积运算转化为矩阵乘法/向量点积，
  在 CKKS 密文空间完成逐窗口的点积计算。

依赖库：
  - TenSEAL：开源全同态加密库（https://github.com/OpenMined/TenSEAL）
  - NumPy：数值计算（明文验证）

运行方式：
  cd /Users/kezshen/sc/task_base
  source .venv/bin/activate
  python fhe_convolution/encrypted_convolution.py
==========================================================
"""

import numpy as np
import tenseal as ts
import time
from typing import List, Tuple


# ================================================================
# 第一部分：工具函数
# ================================================================

def plain_conv2d(
    input_matrix: List[List[float]],
    kernel: List[List[float]],
    stride: int = 1,
    padding: int = 0,
) -> np.ndarray:
    """
    明文二维卷积（单通道），作为 Ground Truth。
    
    参数：
        input_matrix: 输入矩阵 H_in × W_in
        kernel: 卷积核 H_k × W_k
        stride: 步长
        padding: 填充大小
    
    返回：
        output: 输出矩阵 H_out × W_out
    """
    input_arr = np.array(input_matrix, dtype=np.float64)
    kernel_arr = np.array(kernel, dtype=np.float64)
    
    H_in, W_in = input_arr.shape
    H_k, W_k = kernel_arr.shape
    
    # 填充
    if padding > 0:
        input_arr = np.pad(input_arr, pad_width=padding, mode='constant')
    
    H_out = (H_in + 2 * padding - H_k) // stride + 1
    W_out = (W_in + 2 * padding - W_k) // stride + 1
    
    output = np.zeros((H_out, W_out), dtype=np.float64)
    
    for i in range(H_out):
        for j in range(W_out):
            h_start = i * stride
            w_start = j * stride
            region = input_arr[h_start:h_start + H_k, w_start:w_start + W_k]
            output[i, j] = np.sum(region * kernel_arr)
    
    return output


def im2col(
    input_matrix: List[List[float]],
    kernel_size: int,
    stride: int = 1,
) -> List[List[float]]:
    """
    将输入矩阵通过 im2col 展开为窗口向量列表。
    
    对于每个滑动窗口位置，将该窗口内的所有元素展开为一维向量。
    每个窗口向量长度为 kernel_size × kernel_size。
    
    参数：
        input_matrix: 输入矩阵
        kernel_size: 卷积核大小（本例中为 3）
        stride: 步长
    
    返回：
        windows: 窗口向量列表，每个元素长度为 kernel_size^2
                 列表长度 = 输出位置数量 = H_out × W_out
    """
    input_arr = np.array(input_matrix, dtype=np.float64)
    H_in, W_in = input_arr.shape
    H_out = (H_in - kernel_size) // stride + 1
    W_out = (W_in - kernel_size) // stride + 1
    
    windows = []
    for i in range(H_out):
        for j in range(W_out):
            h_start = i * stride
            w_start = j * stride
            window = input_arr[h_start:h_start + kernel_size,
                               w_start:w_start + kernel_size]
            windows.append(window.flatten().tolist())
    
    return windows


# ================================================================
# 第二部分：全同态加密卷积核心实现
# ================================================================

class FHEConvolution:
    """
    全同态加密卷积处理器。
    
    使用 TenSEAL 的 CKKS 方案对输入数据进行加密，
    在密文域完成卷积运算，支持解密验证。
    """
    
    def __init__(
        self,
        poly_modulus_degree: int = 8192,
        coeff_mod_bit_sizes: List[int] = None,
        global_scale: int = 2**40,
    ):
        """
        初始化 CKKS 同态加密上下文。
        
        参数：
            poly_modulus_degree: 多项式模数度（影响安全性和容量）
                                 8192 → 可容纳 4096 个槽位
            coeff_mod_bit_sizes: 系数模数链，决定噪声预算
            global_scale: 全局缩放因子，控制精度
        """
        if coeff_mod_bit_sizes is None:
            # [60, 40, 40, 60] 提供约 40-bit 的噪声预算
            coeff_mod_bit_sizes = [60, 40, 40, 60]
        
        self.context = ts.context(
            ts.SCHEME_TYPE.CKKS,
            poly_modulus_degree=poly_modulus_degree,
            coeff_mod_bit_sizes=coeff_mod_bit_sizes,
        )
        self.context.global_scale = global_scale
        self.context.generate_galois_keys()
        
        print(f"[初始化] CKKS 上下文已创建")
        print(f"  - 多项式模数度: {poly_modulus_degree}")
        print(f"  - 系数模数链: {coeff_mod_bit_sizes}")
        print(f"  - 全局缩放因子: 2^{int(np.log2(global_scale))}")
        print(f"  - 槽位数: {poly_modulus_degree // 2}")
    
    def encrypt_windows(
        self, windows: List[List[float]]
    ) -> List[ts.CKKSVector]:
        """
        逐窗口加密：将每个 im2col 窗口向量加密为 CKKS 密文。
        
        参数：
            windows: im2col 展开后的窗口向量列表
        
        返回：
            encrypted_windows: 加密后的窗口密文列表
        """
        encrypted = []
        for i, window in enumerate(windows):
            enc = ts.ckks_vector(self.context, window)
            encrypted.append(enc)
        return encrypted
    
    def encrypted_convolution(
        self,
        encrypted_windows: List[ts.CKKSVector],
        kernel_flat: List[float],
    ) -> List[ts.CKKSVector]:
        """
        在密文域执行卷积：每个加密窗口与明文卷积核做点积。
        
        数学原理：
            output[i] = Σ_j (encrypted_window[i][j] * kernel[j])
        
        在 CKKS 中，密文与明文的点积（dot）是一个高效的运算，
        内部利用 CKKS 的 SIMD 性质和旋转（galois）操作实现。
        
        参数：
            encrypted_windows: 加密的窗口向量列表
            kernel_flat: 展平后的卷积核（明文）
        
        返回：
            加密的点积结果（每个密文包含一个标量结果）
        """
        results = []
        for i, enc_win in enumerate(encrypted_windows):
            # dot() 在 TenSEAL 中执行密文-明文的点积运算
            # 内部使用循环旋转+乘加实现
            enc_result = enc_win.dot(kernel_flat)
            results.append(enc_result)
        return results
    
    def decrypt_results(
        self,
        encrypted_results: List[ts.CKKSVector],
        output_shape: Tuple[int, int],
    ) -> np.ndarray:
        """
        解密卷积结果并重塑为输出矩阵。
        
        参数：
            encrypted_results: 加密的点积结果
            output_shape: 输出矩阵形状 (H_out, W_out)
        
        返回：
            解密后的输出矩阵
        """
        decrypted_values = []
        for enc_res in encrypted_results:
            # decrypt() 返回 Python list，点积结果只有一个元素
            val = enc_res.decrypt()
            decrypted_values.append(val[0])
        
        return np.array(decrypted_values, dtype=np.float64).reshape(output_shape)


# ================================================================
# 第三部分：主实验流程
# ================================================================

def main():
    print("=" * 70)
    print("  全同态加密（FHE）密文卷积实验")
    print("  基于 TenSEAL / CKKS 方案")
    print("=" * 70)
    print()
    
    # ----------------------------------------------------------
    # 实验参数定义
    # ----------------------------------------------------------
    # 4×4 输入矩阵（单通道，如一幅 4×4 的灰度图像）
    input_matrix = [
        [1.0, 2.0, 3.0, 4.0],
        [5.0, 6.0, 7.0, 8.0],
        [9.0, 10.0, 11.0, 12.0],
        [13.0, 14.0, 15.0, 16.0],
    ]
    
    # 3×3 卷积核（如 Sobel 垂直边缘检测核的变体）
    kernel = [
        [1.0, 0.0, -1.0],
        [1.0, 0.0, -1.0],
        [1.0, 0.0, -1.0],
    ]
    
    STRIDE = 1
    PADDING = 0
    
    print("【实验参数】")
    print(f"  输入矩阵: {len(input_matrix)}×{len(input_matrix[0])}")
    for row in input_matrix:
        print(f"    {[int(x) if x == int(x) else x for x in row]}")
    print()
    print(f"  卷积核: {len(kernel)}×{len(kernel[0])}")
    for row in kernel:
        print(f"    {[int(x) if x == int(x) else x for x in row]}")
    print(f"  步长: {STRIDE}, 填充: {PADDING}")
    print(f"  预期输出尺寸: {len(input_matrix) - len(kernel) + 1}×"
          f"{len(input_matrix[0]) - len(kernel[0]) + 1}")
    print()
    
    # ----------------------------------------------------------
    # Step 1: 明文卷积（Ground Truth）
    # ----------------------------------------------------------
    print("=" * 70)
    print("  Step 1: 明文卷积计算（Ground Truth）")
    print("=" * 70)
    
    t0 = time.time()
    plain_output = plain_conv2d(input_matrix, kernel, stride=STRIDE, padding=PADDING)
    plain_time = time.time() - t0
    
    print(f"  明文输出矩阵 ({plain_output.shape[0]}×{plain_output.shape[1]}):")
    for row in plain_output:
        print(f"    {[round(x, 4) for x in row]}")
    print(f"  耗时: {plain_time * 1000:.4f} ms")
    print()
    
    # ----------------------------------------------------------
    # Step 2: im2col 展开
    # ----------------------------------------------------------
    print("=" * 70)
    print("  Step 2: im2col 窗口展开")
    print("=" * 70)
    
    windows = im2col(input_matrix, kernel_size=len(kernel), stride=STRIDE)
    kernel_flat = [k for row in kernel for k in row]
    
    H_out = (len(input_matrix) - len(kernel)) // STRIDE + 1
    W_out = (len(input_matrix[0]) - len(kernel[0])) // STRIDE + 1
    print(f"  输出位置数: {H_out}×{W_out} = {len(windows)}")
    print(f"  每个窗口大小: {len(kernel)}×{len(kernel[0])} → {len(kernel_flat)} 维向量")
    print()
    for idx, window in enumerate(windows):
        row = idx // W_out
        col = idx % W_out
        print(f"  窗口 [{row},{col}]: {[int(x) if x == int(x) else x for x in window]}")
    print(f"  卷积核展开: {[int(x) if x == int(x) else x for x in kernel_flat]}")
    print()
    
    # ----------------------------------------------------------
    # Step 3: 初始化 FHE 上下文 & 加密窗口
    # ----------------------------------------------------------
    print("=" * 70)
    print("  Step 3: 初始化 CKKS 加密上下文 & 加密窗口数据")
    print("=" * 70)
    print()
    
    fhe_conv = FHEConvolution()
    print()
    
    t0 = time.time()
    encrypted_windows = fhe_conv.encrypt_windows(windows)
    encrypt_time = time.time() - t0
    
    print(f"  已加密 {len(encrypted_windows)} 个窗口向量")
    print(f"  加密耗时: {encrypt_time * 1000:.4f} ms")
    print(f"  每个密文大小: ~{len(encrypted_windows[0].serialize())} bytes (序列化后)")
    print()
    
    # ----------------------------------------------------------
    # Step 4: 密文域卷积运算
    # ----------------------------------------------------------
    print("=" * 70)
    print("  Step 4: 密文域卷积运算（Encrypted Convolution）")
    print("=" * 70)
    print()
    
    print("  对每个加密窗口执行: enc_window.dot(kernel_flat)")
    print("  即: output[i] = Σ_j (encrypted_input[i][j] × kernel[j])")
    print()
    
    t0 = time.time()
    encrypted_results = fhe_conv.encrypted_convolution(
        encrypted_windows, kernel_flat
    )
    conv_time = time.time() - t0
    
    print(f"  密文卷积完成，得到 {len(encrypted_results)} 个加密结果")
    print(f"  卷积耗时: {conv_time * 1000:.4f} ms")
    print()
    
    # ----------------------------------------------------------
    # Step 5: 解密 & 验证
    # ----------------------------------------------------------
    print("=" * 70)
    print("  Step 5: 解密结果 & 正确性验证")
    print("=" * 70)
    print()
    
    t0 = time.time()
    decrypted_output = fhe_conv.decrypt_results(
        encrypted_results, output_shape=(H_out, W_out)
    )
    decrypt_time = time.time() - t0
    
    print(f"  解密后的密文输出矩阵 ({H_out}×{W_out}):")
    for row in decrypted_output:
        print(f"    {[round(x, 4) for x in row]}")
    print(f"  解密耗时: {decrypt_time * 1000:.4f} ms")
    print()
    
    print(f"  明文输出（Ground Truth）:")
    for row in plain_output:
        print(f"    {[round(x, 4) for x in row]}")
    print()
    
    # 逐元素对比
    print("  逐元素对比:")
    all_match = True
    for i in range(H_out):
        for j in range(W_out):
            diff = abs(decrypted_output[i, j] - plain_output[i, j])
            match_mark = "✓" if diff < 1e-3 else "✗"
            if diff >= 1e-3:
                all_match = False
            print(f"    [{i},{j}] 明文: {plain_output[i, j]:>8.4f}  "
                  f"密文: {decrypted_output[i, j]:>8.4f}  "
                  f"差值: {diff:.2e}  {match_mark}")
    print()
    
    # 总体验证
    print("=" * 70)
    print("  结果验证")
    print("=" * 70)
    is_close = np.allclose(plain_output, decrypted_output, atol=1e-3)
    
    if is_close and all_match:
        print()
        print("  ✅ 验证通过！密文卷积结果与明文卷积结果一致。")
        print()
        print("  这表明：")
        print("    1. TenSEAL / CKKS 全同态加密方案可以正确执行卷积运算")
        print("    2. 加密后的数据在不解密的情况下完成了完整的卷积计算")
        print("    3. 解密结果与直接明文计算的结果在浮点精度范围内一致")
        print()
    else:
        print("  ❌ 验证失败！存在差异超出容差范围。")
    
    # 性能总结
    print("=" * 70)
    print("  性能统计")
    print("=" * 70)
    print(f"  加密阶段耗时:     {encrypt_time * 1000:>10.4f} ms")
    print(f"  密文卷积耗时:     {conv_time * 1000:>10.4f} ms")
    print(f"  解密阶段耗时:     {decrypt_time * 1000:>10.4f} ms")
    print(f"  同态总耗时:       {(encrypt_time + conv_time + decrypt_time) * 1000:>10.4f} ms")
    print(f"  明文卷积耗时:     {plain_time * 1000:>10.4f} ms")
    print()
    print("  注：同态加密引入了额外的计算开销（加密、密文运算、解密），")
    print("  但换来了数据隐私保护——在整个计算过程中，原始数据始终保持加密状态。")
    print()


if __name__ == "__main__":
    main()
