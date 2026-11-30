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

#pragma once

#include "keyutils.h"

#include <openssl/evp.h>

using namespace QCA;

namespace opensslQCAPlugin {

// note: this class squelches processing errors, since QCA doesn't care about them
class EVPKey
{
public:
    EVPKey() = default;
    EVPKey(const EVPKey &from);
    EVPKey &operator=(const EVPKey &from) = delete;
    ~EVPKey();

    // Takes ownership of one EVP_PKEY reference and discards operation state.
    void reset(EVP_PKEY *key = nullptr);
    EVP_PKEY *pkey() const { return key_.get(); }
    int bits() const { return key_ ? EVP_PKEY_bits(key_.get()) : 0; }
    void        startSign(const EVP_MD *type);
    void        startSignError();
    void        startVerify(const EVP_MD *type);
    void        startVerifyError();
    void        update(const MemoryRegion &in);
    SecureArray endSign();
    bool        endVerify(const SecureArray &sig);

private:
    enum State { Idle, SignActive, SignError, VerifyActive, VerifyError };
    void clearOperation();
    bool ensureDigestContext();

    PkeyPtr     key_;
    MdCtxPtr    mdctx_;
    State       state = Idle;
    bool        raw_type = false;
    SecureArray raw;
};

}
