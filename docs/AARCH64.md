# lazer on aarch64 (Raspberry Pi 4, Android phones)

This branch (`aarch64`) is upstream lazer plus two kinds of changes, so that
lazer and its LNP proofs build and run fast on 64-bit ARM. It was tested on
a Raspberry Pi 4 (Cortex-A72, no ARMv8 crypto extensions) and in Termux on an
Android phone (Galaxy A34 5G: Cortex-A78/A55).

1. **Port** (R. Polig): on non-x86 CPUs, lazer uses its portable code paths:
   - a constant-time bitsliced AES instead of AES-NI;
   - Falcon without AVX2;
   - HEXL's native kernels.
2. **Optimizations**: native aarch64 code for the hot spots that the port
   leaves slow.

Two properties hold for every change:

- **Proofs are bit-identical.** Each change computes exactly the same bytes as
  the code it replaces, for all inputs. Proofs made on a Pi verify on x86-64
  and the other way round, and a run with fixed randomness produces the same
  transcript on both.
- **x86-64 is unchanged.** An x86-64 build compiles exactly the upstream code,
  including its AES-NI, AVX2 and AVX-512 paths. Every aarch64 change sits
  behind a switch that is never set on x86-64, with the upstream code kept
  unchanged in the `#else` branch.

The LaBRADOR backend (`liblabrador*.so`) is AVX-512 code and is only built on
x86-64. `pip install -e .` builds it best-effort and continues without it.

## Switches

| switch | where it is set | when | what it enables |
|---|---|---|---|
| `X86_NATIVE` (make) | `Makefile` | x86-64, unless `make PORTABLE=1` | upstream build rules; otherwise the port's (HEXL patch) |
| `TARGET` | `config.h` | `TARGET_AMD64` on x86-64, else `TARGET_GENERIC` | upstream's two code paths |
| `LAZER_AARCH64` | `src/lazer-in2.h` (lazer.h) | aarch64, unless `-DLAZER_NO_AARCH64` | the optimizations below |
| `LAZER_AES_NEONBS` | `src/lazer-in2.h` | `LAZER_AARCH64` and NEON | NEON AES-256-CTR |

`-DLAZER_NO_AARCH64` compiles the original code on aarch64 as well.

## Build and test

On a Raspberry Pi (64-bit Raspberry Pi OS) or another aarch64 Linux:

```sh
sudo apt install build-essential cmake git unzip libgmp-dev libmpfr-dev \
                 python3-dev python3-cffi valgrind
git clone -b aarch64 <this fork> lazer
cd lazer
pip install -e .        # builds liblazer.so and the Python bindings
make check              # lazer's tests (rng-test checks the AES keystream; needs valgrind)
make -C tests/aarch64 check    # src/modred.h against C's %
```

In Termux on Android (`pkg install clang make cmake git python libgmp libmpfr
binutils`), the Android headers must be those of API level 28 or later
(`aligned_alloc`, `getentropy`), while Termux's clang defaults to 24. CMake 4
also needs a policy override for HEXL's bundled cpu_features:

```sh
export CPPFLAGS=--target=aarch64-unknown-linux-android28 CMAKE_POLICY_VERSION_MINIMUM=3.5
make MARCH="-march=native --target=aarch64-unknown-linux-android28" lib-shared
(cd python && python3 lazer_cffi_build.py ..)
```

On x86-64 (or with an x86-64 cross target), check that this branch compiles
exactly upstream's code:

```sh
git clone https://github.com/lazer-crypto/lazer.git ../lazer-upstream
(cd ../lazer-upstream && git checkout b958e24)
scripts/check_x86_identical.sh ../lazer-upstream
```

`abdlop-test` fails in about 1 of 10 runs (`tests/abdlop-test.c:146`, marked
"sometimes fails" upstream). This is upstream behaviour: with fixed OS
randomness, this branch and the port alone fail for exactly the same seeds.

## What changed

| change | where | why only on aarch64 | effect on a Pi 4 |
|---|---|---|---|
| Constant-time NEON bitsliced AES-CTR, 8 blocks per pass, bitsliced keys cached | `src/aes-neonbs.h`, `src/aes256ctr.c` | x86-64 uses AES-NI | 2.2–2.4x |
| HEXL `MSB()` via `clz` instead of `std::log2l` | `src/hexl.patch` | `long double` is 128-bit *software* float on aarch64 | about 10% of LNP time removed |
| Branch-free 128-by-64-bit remainder (Möller–Granlund) instead of libgcc `__modti3`; int64 Schwartz–Zippel accumulation; fewer copies and allocations | `src/modred.h`, `src/vr_accum.h`, `src/lin-proofs.c`, `src/poly.c`, `src/int.c`, `src/intvec.c` | aarch64 has no 128-by-64-bit divide, so `__modti3` is a slow library call | LNP prove and verify 23–43% faster |
| `explicit_bzero` for bionic | `src/lazer-in2.h` | only with `__ANDROID__` | (portability) |

The comments in the code give the exactness argument for each change.

### Side channels

None of the changes adds a secret-dependent branch or memory access:
- the AES is bitsliced;
- `modred.h` is branch-free and *removes* the variable-time `__modti3`
  division that the port applies to secret coefficients.

## How this was verified

- **modred.h:** `tests/aarch64/modred-test.c` compares it with C's `%` and
  with the original code, on random and edge-case inputs.
- **AES:** `tests/rng-test.c` checks the keystream against known answers.
- **End to end:** the device-binding protocol (both of its proofs are LNP
  proofs) was run with deterministic OS randomness, and every message and
  proof was hashed. The hashes equal those of the build with the port only.
- **x86-64:** `scripts/check_x86_identical.sh <upstream checkout>` preprocesses
  the library's translation units with x86-64 AVX-512 flags, in this branch
  and in upstream lazer b958e24. All of them are identical.
