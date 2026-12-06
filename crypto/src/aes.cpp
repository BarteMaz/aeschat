#include "crypto/aes.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

#include "crypto/aes_tables.hpp"
#include "crypto/secure_key.hpp"

namespace aeschat::crypto {

namespace {

/// The AES state: 16 bytes, column-major (state[r + 4c] is row r, column c),
/// exactly like the input block (FIPS-197, 3.4).
using State = std::array<std::uint8_t, Aes128::block_size>;

// ---------------------------------------------------------------------------
// Round transformations (FIPS-197, 5.1 and 5.3).
// ---------------------------------------------------------------------------

/// Number of rows (and columns) of the state matrix.
constexpr std::size_t kRows = 4;
constexpr std::size_t kColumns = 4;

/// Index of the byte in row `row`, column `column` (FIPS-197, 3.4: column-major).
constexpr std::size_t at(std::size_t row, std::size_t column) noexcept {
    return row + kRows * column;
}

/// state[i] = sbox[state[i]]
void sub_bytes(State& state) noexcept {
    for (auto& byte : state) {
        byte = aes_tables::sbox[byte];
    }
}

/// Row r is rotated left by r positions.
void shift_rows(State& state) noexcept {
    const State old = state;
    // Row 0 is not shifted, so the loop starts at row 1.
    for (std::size_t row = 1; row < kRows; ++row) {
        for (std::size_t column = 0; column < kColumns; ++column) {
            state[at(row, column)] = old[at(row, (column + row) % kColumns)];
        }
    }
}

/// Every column is multiplied by {03}x^3 + {01}x^2 + {01}x + {02} (mod x^4 + 1).
///
/// In matrix form, for one column (a0, a1, a2, a3):
///   b0 = 2*a0 ^ 3*a1 ^   a2 ^   a3
///   b1 =   a0 ^ 2*a1 ^ 3*a2 ^   a3
///   b2 =   a0 ^   a1 ^ 2*a2 ^ 3*a3
///   b3 = 3*a0 ^   a1 ^   a2 ^ 2*a3
/// With all = a0 ^ a1 ^ a2 ^ a3 and 3*x = 2*x ^ x this becomes
///   b_i = a_i ^ all ^ 2*(a_i ^ a_(i+1)),
/// which needs only 4 xtime calls per column.
void mix_columns(State& state) noexcept {
    for (std::size_t column = 0; column < kColumns; ++column) {
        const std::uint8_t a0 = state[at(0, column)];
        const std::uint8_t a1 = state[at(1, column)];
        const std::uint8_t a2 = state[at(2, column)];
        const std::uint8_t a3 = state[at(3, column)];
        const auto all = static_cast<std::uint8_t>(a0 ^ a1 ^ a2 ^ a3);

        state[at(0, column)] = static_cast<std::uint8_t>(a0 ^ all ^ aes_tables::xtime(a0 ^ a1));
        state[at(1, column)] = static_cast<std::uint8_t>(a1 ^ all ^ aes_tables::xtime(a1 ^ a2));
        state[at(2, column)] = static_cast<std::uint8_t>(a2 ^ all ^ aes_tables::xtime(a2 ^ a3));
        state[at(3, column)] = static_cast<std::uint8_t>(a3 ^ all ^ aes_tables::xtime(a3 ^ a0));
    }
}

/// state ^= round key number `round`.
void add_round_key(State& state, std::span<const std::byte> round_keys,
                   std::size_t round) noexcept {
    const auto key = round_keys.subspan(round * Aes128::block_size, Aes128::block_size);
    for (std::size_t i = 0; i < state.size(); ++i) {
        state[i] ^= std::to_integer<std::uint8_t>(key[i]);
    }
}

/// state[i] = inv_sbox[state[i]]
void inv_sub_bytes(State& state) noexcept {
    for (auto& byte : state) {
        byte = aes_tables::inv_sbox[byte];
    }
}

/// Row r is rotated right by r positions (undoes shift_rows).
void inv_shift_rows(State& state) noexcept {
    const State old = state;
    for (std::size_t row = 1; row < kRows; ++row) {
        for (std::size_t column = 0; column < kColumns; ++column) {
            state[at(row, (column + row) % kColumns)] = old[at(row, column)];
        }
    }
}

/// Inverse matrix: {0b}x^3 + {0d}x^2 + {09}x + {0e}.
///
/// The inverse polynomial factors as
///   {0b}x^3 + {0d}x^2 + {09}x + {0e} = ({03}x^3 + {01}x^2 + {01}x + {02}) * ({04}x^2 + {05})
/// (mod x^4 + 1), so InvMixColumns = MixColumns after a cheap pre-step that
/// multiplies every column by {04}x^2 + {05}:
///   a0 ^= 4*(a0 ^ a2),  a1 ^= 4*(a1 ^ a3),  a2 ^= 4*(a0 ^ a2),  a3 ^= 4*(a1 ^ a3).
/// ("The Design of Rijndael", section 4.1.3.)
void inv_mix_columns(State& state) noexcept {
    for (std::size_t column = 0; column < kColumns; ++column) {
        const auto even = aes_tables::xtime(aes_tables::xtime(
            static_cast<std::uint8_t>(state[at(0, column)] ^ state[at(2, column)])));
        const auto odd = aes_tables::xtime(aes_tables::xtime(
            static_cast<std::uint8_t>(state[at(1, column)] ^ state[at(3, column)])));
        state[at(0, column)] ^= even;
        state[at(1, column)] ^= odd;
        state[at(2, column)] ^= even;
        state[at(3, column)] ^= odd;
    }
    mix_columns(state);
}

}  // namespace

Aes128::Aes128(std::span<const std::byte, key_size> key) {
    expand_key(key);
}

Aes128::Aes128(Aes128&& other) noexcept : Cipher(), round_keys_(other.round_keys_) {
    secure_zero(other.round_keys_);
}

Aes128& Aes128::operator=(Aes128&& other) noexcept {
    if (this != &other) {
        round_keys_ = other.round_keys_;
        secure_zero(other.round_keys_);
    }
    return *this;
}

Aes128::~Aes128() {
    secure_zero(round_keys_);
}

void Aes128::expand_key(std::span<const std::byte, key_size> key) {
    // FIPS-197, 5.2. The schedule is a sequence of 4-byte words w[0..43];
    // word i occupies bytes [4i, 4i + 4) of round_keys_, so round key r
    // (words 4r..4r+3) is simply bytes [16r, 16r + 16).
    constexpr std::size_t word_size = 4;
    constexpr std::size_t key_words = key_size / word_size;           // Nk = 4
    constexpr std::size_t total_words = round_keys_size / word_size;  // Nb * (Nr + 1) = 44

    // w[0..Nk-1] is the cipher key itself.
    std::ranges::copy(key, round_keys_.begin());

    std::array<std::byte, word_size> temp{};
    for (std::size_t i = key_words; i < total_words; ++i) {
        const std::size_t offset = i * word_size;  // first byte of w[i]

        // temp = w[i - 1]
        std::copy_n(round_keys_.begin() + static_cast<std::ptrdiff_t>(offset - word_size),
                    word_size, temp.begin());

        if (i % key_words == 0) {
            // RotWord: (a0, a1, a2, a3) -> (a1, a2, a3, a0)
            std::ranges::rotate(temp, temp.begin() + 1);
            // SubWord: S-box on every byte
            for (auto& b : temp) {
                b = static_cast<std::byte>(aes_tables::sbox[std::to_integer<std::uint8_t>(b)]);
            }
            // Rcon[i / Nk] = (rc, 00, 00, 00): only the first byte changes.
            temp[0] ^= static_cast<std::byte>(aes_tables::rcon[i / key_words]);
        }

        // w[i] = w[i - Nk] ^ temp. w[i - Nk] starts exactly key_size bytes earlier.
        for (std::size_t j = 0; j < word_size; ++j) {
            round_keys_[offset + j] = round_keys_[offset + j - key_size] ^ temp[j];
        }
    }

    // temp held key material.
    secure_zero(temp);
}

void Aes128::encrypt_block(std::span<const std::byte, block_size> in,
                           std::span<std::byte, block_size> out) const {
    // FIPS-197, Figure 5 (Cipher). Work on a local copy of the state, so
    // `in` and `out` may point to the same buffer.
    State state{};
    std::ranges::transform(in, state.begin(),
                           [](std::byte b) { return std::to_integer<std::uint8_t>(b); });

    add_round_key(state, round_keys_, 0);

    for (std::size_t round = 1; round < rounds; ++round) {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, round_keys_, round);
    }

    // The final round has no MixColumns.
    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, round_keys_, rounds);

    std::ranges::transform(state, out.begin(),
                           [](std::uint8_t b) { return static_cast<std::byte>(b); });
}

void Aes128::decrypt_block(std::span<const std::byte, block_size> in,
                           std::span<std::byte, block_size> out) const {
    // FIPS-197, Figure 12 (InvCipher): the steps of encrypt_block in reverse
    // order, each replaced by its inverse; round keys are used from 10 down to 0.
    State state{};
    std::ranges::transform(in, state.begin(),
                           [](std::byte b) { return std::to_integer<std::uint8_t>(b); });

    add_round_key(state, round_keys_, rounds);

    for (std::size_t round = rounds - 1; round > 0; --round) {
        inv_shift_rows(state);
        inv_sub_bytes(state);
        add_round_key(state, round_keys_, round);
        inv_mix_columns(state);
    }

    // Undo the first round (which had no MixColumns on the encryption side).
    inv_shift_rows(state);
    inv_sub_bytes(state);
    add_round_key(state, round_keys_, 0);

    std::ranges::transform(state, out.begin(),
                           [](std::uint8_t b) { return static_cast<std::byte>(b); });
}

}  // namespace aeschat::crypto
