/*
 * Copyright (C) 2004-2007  Justin Karneges <justin@affinix.com>
 * Copyright (C) 2004-2006  Brad Hards <bradh@frogmouth.net>
 * Copyright (C) 2013-2016  Ivan Romanov <drizt@land.ru>
 * Copyright (C) 2017       Fabian Vogt <fabian@ritter-vogt.de>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA
 *
 */

#include "evpkey.h"
#include "keyutils.h"

#include <openssl/rsa.h>

#include <limits>

namespace opensslQCAPlugin {

namespace {
static SecureArray rsaRawSign(EVP_PKEY *pkey, const SecureArray &input)
{
    PkeyCtxPtr context(newPkeyContext(pkey));
    if (!context || EVP_PKEY_sign_init(context.get()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(context.get(), RSA_PKCS1_PADDING) <= 0)
        return {};

    size_t outputSize = 0;
    if (EVP_PKEY_sign(context.get(),
                      nullptr,
                      &outputSize,
                      reinterpret_cast<const unsigned char *>(input.data()),
                      static_cast<size_t>(input.size())) <= 0 ||
        outputSize == 0 || outputSize > static_cast<size_t>(std::numeric_limits<int>::max()))
        return {};

    SecureArray output(static_cast<int>(outputSize));
    if (EVP_PKEY_sign(context.get(),
                      reinterpret_cast<unsigned char *>(output.data()),
                      &outputSize,
                      reinterpret_cast<const unsigned char *>(input.data()),
                      static_cast<size_t>(input.size())) <= 0 ||
        outputSize > static_cast<size_t>(output.size()))
        return {};

    output.resize(static_cast<int>(outputSize));
    return output;
}

static bool rsaRawVerifyRecover(EVP_PKEY *pkey, const SecureArray &signature, SecureArray *output)
{
    if (!output)
        return false;

    PkeyCtxPtr context(newPkeyContext(pkey));
    if (!context || EVP_PKEY_verify_recover_init(context.get()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(context.get(), RSA_PKCS1_PADDING) <= 0)
        return false;

    size_t outputSize = 0;
    if (EVP_PKEY_verify_recover(context.get(),
                                nullptr,
                                &outputSize,
                                reinterpret_cast<const unsigned char *>(signature.data()),
                                static_cast<size_t>(signature.size())) <= 0 ||
        outputSize > static_cast<size_t>(std::numeric_limits<int>::max()))
        return false;

    SecureArray recovered(static_cast<int>(outputSize));
    if (EVP_PKEY_verify_recover(context.get(),
                                reinterpret_cast<unsigned char *>(recovered.data()),
                                &outputSize,
                                reinterpret_cast<const unsigned char *>(signature.data()),
                                static_cast<size_t>(signature.size())) <= 0 ||
        outputSize > static_cast<size_t>(recovered.size()))
        return false;

    recovered.resize(static_cast<int>(outputSize));
    *output = recovered;
    return true;
}
} // namespace

EVPKey::EVPKey(const EVPKey &from)
    : key_(retainPkey(from.pkey()))
{
    // A context copy retains the key, not an active signature operation.
}

EVPKey::~EVPKey() = default;

void EVPKey::clearOperation()
{
    raw.clear();
    raw_type = false;
    state = Idle;
    if (mdctx_ && EVP_MD_CTX_reset(mdctx_.get()) != 1)
        mdctx_.reset();
}

void EVPKey::reset(EVP_PKEY *key)
{
    clearOperation();
    key_.reset(key);
}

bool EVPKey::ensureDigestContext()
{
    if (!mdctx_)
        mdctx_.reset(EVP_MD_CTX_new());
    return bool(mdctx_);
}

void EVPKey::startSign(const EVP_MD *type)
{
    clearOperation();
    if (!key_) {
        state = SignError;
        return;
    }
    state = SignActive;
    raw_type = !type;
    if (type && (!ensureDigestContext() || EVP_SignInit_ex(mdctx_.get(), type, nullptr) != 1))
        startSignError();
}

void EVPKey::startSignError()
{
    clearOperation();
    state = SignError;
}

void EVPKey::startVerify(const EVP_MD *type)
{
    clearOperation();
    if (!key_) {
        state = VerifyError;
        return;
    }
    state = VerifyActive;
    raw_type = !type;
    if (type && (!ensureDigestContext() || EVP_VerifyInit_ex(mdctx_.get(), type, nullptr) != 1))
        startVerifyError();
}

void EVPKey::startVerifyError()
{
    clearOperation();
    state = VerifyError;
}

void EVPKey::update(const MemoryRegion &in)
{
    if (state == SignActive || state == VerifyActive) {
        if (raw_type) {
            raw += in;
        } else if (state == SignActive) {
            if (EVP_SignUpdate(mdctx_.get(), in.data(), static_cast<unsigned int>(in.size())) != 1)
                startSignError();
        } else if (EVP_VerifyUpdate(mdctx_.get(), in.data(), static_cast<unsigned int>(in.size())) != 1) {
            startVerifyError();
        }
    }
}

SecureArray EVPKey::endSign()
{
    if (state != SignActive)
        return {};

    SecureArray output;
    if (raw_type) {
        if (EVP_PKEY_id(pkey()) == EVP_PKEY_RSA)
            output = rsaRawSign(pkey(), raw);
    } else {
        const int maximumSize = EVP_PKEY_size(pkey());
        if (maximumSize > 0) {
            output.resize(maximumSize);
            unsigned int outputSize = static_cast<unsigned int>(output.size());
            if (EVP_SignFinal(mdctx_.get(), reinterpret_cast<unsigned char *>(output.data()), &outputSize, pkey()) == 1
                && outputSize <= static_cast<unsigned int>(output.size()))
                output.resize(static_cast<int>(outputSize));
            else
                output.clear();
        }
    }
    clearOperation();
    return output;
}

bool EVPKey::endVerify(const SecureArray &sig)
{
    if (state != VerifyActive)
        return false;

    bool verified = false;
    if (raw_type) {
        SecureArray recovered;
        verified = EVP_PKEY_id(pkey()) == EVP_PKEY_RSA
            && rsaRawVerifyRecover(pkey(), sig, &recovered) && recovered == raw;
    } else {
        verified = EVP_VerifyFinal(mdctx_.get(),
                                   reinterpret_cast<const unsigned char *>(sig.data()),
                                   static_cast<unsigned int>(sig.size()), pkey()) == 1;
    }
    clearOperation();
    return verified;
}

} // namespace opensslQCAPlugin
