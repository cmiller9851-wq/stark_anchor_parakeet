import array
import math
import time
from typing import Dict, List, Tuple


class FastHadamardTransform:
    """
    Executes in-place Fast Walsh-Hadamard Transform on 1D numerical sequences.
    """

    @staticmethod
    def is_power_of_two(n: int) -> bool:
        return n > 0 and (n & (n - 1)) == 0

    def transform_inplace(self, data: array.array) -> None:
        """
        Computes the unnormalized FWHT in-place using iterative butterfly stages.
        
        Args:
            data: Contiguous float array of length N where N = 2^k.
        """
        n = len(data)
        if not self.is_power_of_two(n):
            raise ValueError("Input sequence length must be a power of 2 (2^k).")

        h = 1
        while h < n:
            for i in range(0, n, h * 2):
                for j in range(i, i + h):
                    x = data[j]
                    y = data[j + h]
                    data[j] = x + y
                    data[j + h] = x - y
            h *= 2

    def normalize(self, data: array.array) -> None:
        """Applies 1/sqrt(N) unitary scaling across state vector."""
        n = len(data)
        scale = 1.0 / math.sqrt(n)
        for i in range(n):
            data[i] *= scale


def benchmark_throughput(power_min: int = 10, power_max: int = 20) -> List[Dict[str, float]]:
    """
    Executes scaling benchmark across dimension sizes from 2^power_min to 2^power_max.
    """
    fht = FastHadamardTransform()
    results = []

    for k in range(power_min, power_max + 1):
        size = 1 << k
        # Allocate contiguous double-precision float array
        raw_data = array.array('d', [float(i % 17) for i in range(size)])

        start_time = time.perf_counter()
        fht.transform_inplace(raw_data)
        fht.normalize(raw_data)
        elapsed_sec = time.perf_counter() - start_time

        elements_per_sec = size / elapsed_sec if elapsed_sec > 0 else 0.0

        results.append({
            "power_k": k,
            "vector_dimension": size,
            "latency_ms": elapsed_sec * 1000.0,
            "throughput_elem_per_sec": elements_per_sec
        })

    return results


if __name__ == "__main__":
    print("Executing FWHT Throughput Benchmark across 2^10 to 2^18 elements...\n")
    benchmarks = benchmark_throughput(power_min=10, power_max=18)

    print(f"{'2^k':<6} | {'Dimension':<12} | {'Latency (ms)':<14} | {'Throughput (elem/sec)':<22}")
    print("-" * 62)
    for row in benchmarks:
        print(
            f"{row['power_k']:<6} | "
            f"{row['vector_dimension']:<12} | "
            f"{row['latency_ms']:<14.3f} | "
            f"{row['throughput_elem_per_sec']:<22,.0f}"
        )
