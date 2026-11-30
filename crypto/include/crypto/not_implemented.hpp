#pragma once

#include <stdexcept>
#include <string>

namespace aeschat::crypto {

/// Thrown by cryptographic primitives that have not been written yet.
///
/// The algorithms in this module (AES-128, CTR, CMAC, KDF) are intentionally
/// left as stubs: they are implemented by hand as part of the project.
/// Every stub throws this exception so that a missing piece is reported
/// loudly instead of silently producing wrong data.
class NotImplemented : public std::logic_error {
public:
    explicit NotImplemented(const std::string& what)
        : std::logic_error("not implemented yet: " + what) {}
};

}  // namespace aeschat::crypto
