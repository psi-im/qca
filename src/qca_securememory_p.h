/*
 * Private secure memory pool for QCA.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#pragma once

#include <cstddef>

namespace QCA {
void secureMemoryInit(int preallocKiB);
void secureMemoryDeinit();
bool secureMemoryAvailable();
void *secureAllocate(std::size_t bytes);
bool secureResizeInPlace(void *p, std::size_t bytes);
void secureFree(void *p) noexcept;
std::size_t secureAllocationSize(const void *p) noexcept;
void secureWipe(void *p, std::size_t bytes) noexcept;
}
