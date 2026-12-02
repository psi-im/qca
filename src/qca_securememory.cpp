/*
 * Private secure memory pool for QCA.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "qca_securememory_p.h"

#include <QtGlobal>
#include <algorithm>
#include <cstdlib>
#include <limits>
#include <iterator>
#include <list>
#include <mutex>
#include <new>
#include <unordered_map>
#include <vector>

#ifdef Q_OS_WIN
#include <qt_windows.h>
#elif defined(Q_OS_UNIX)
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace QCA {

void secureWipe(void *p, std::size_t bytes) noexcept
{
    auto *out = static_cast<volatile unsigned char *>(p);
    while (bytes--)
        *out++ = 0;
}

namespace {
constexpr std::size_t Unit = alignof(std::max_align_t);
constexpr std::size_t Slab = 64 * 1024;

std::size_t roundUp(std::size_t n, std::size_t alignment)
{
    if (n > std::numeric_limits<std::size_t>::max() - (alignment - 1))
        throw std::bad_alloc();
    return ((n + alignment - 1) / alignment) * alignment;
}

std::size_t pageSize()
{
#ifdef Q_OS_WIN
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    return info.dwPageSize;
#elif defined(Q_OS_UNIX)
    const long n = sysconf(_SC_PAGESIZE);
    return n > 0 ? std::size_t(n) : 4096;
#else
    return 4096;
#endif
}

struct Region {
    const std::size_t size;
    std::vector<unsigned char> used;
    unsigned char *data = nullptr;
    std::size_t live = 0;
    std::size_t firstFree = 0;
    const bool dedicated;
    bool locked = false;
    bool reserve = false;
    bool retired = false;

    Region(std::size_t bytes, bool direct, bool lock)
        : size(roundUp(bytes, pageSize())), used(direct ? 0 : size / Unit, 0),
          dedicated(direct)
    {
#ifdef Q_OS_WIN
        data = static_cast<unsigned char *>(VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (data && lock)
            locked = VirtualLock(data, size) != 0;
#elif defined(Q_OS_UNIX)
        void *p = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED) {
            data = static_cast<unsigned char *>(p);
#ifdef MADV_DONTDUMP
            (void)madvise(data, size, MADV_DONTDUMP);
#elif defined(MADV_NOCORE)
            (void)madvise(data, size, MADV_NOCORE);
#endif
            if (lock)
                locked = mlock(data, size) == 0;
        }
#else
        Q_UNUSED(lock);
        data = static_cast<unsigned char *>(std::calloc(1, size));
#endif
        if (!data)
            throw std::bad_alloc();
    }

    Region(const Region &) = delete;
    Region &operator=(const Region &) = delete;

    ~Region()
    {
        // Every returned allocation is wiped before its slots become free.
        // Wipe the entire backing region as well before releasing it.
        secureWipe(data, size);
#ifdef Q_OS_WIN
        if (locked)
            VirtualUnlock(data, size);
        VirtualFree(data, 0, MEM_RELEASE);
#elif defined(Q_OS_UNIX)
        if (locked)
            munlock(data, size);
        munmap(data, size);
#else
        std::free(data);
#endif
    }

    unsigned char *take(std::size_t units)
    {
        if (retired || dedicated || units > used.size() - firstFree)
            return nullptr;
        std::size_t run = 0;
        for (std::size_t i = firstFree; i < used.size(); ++i) {
            run = used[i] ? 0 : run + 1;
            if (run == units) {
                const std::size_t start = i + 1 - units;
                std::fill_n(used.begin() + start, units, 1);
                while (firstFree < used.size() && used[firstFree])
                    ++firstFree;
                return data + start * Unit;
            }
        }
        return nullptr;
    }

    bool extend(unsigned char *p, std::size_t units)
    {
        if (retired)
            return false;
        const std::size_t start = std::size_t(p - data) / Unit;
        if (units > used.size() - start)
            return false;
        const auto begin = used.begin() + start;
        const auto end = begin + units;
        if (std::any_of(begin, end, [](unsigned char value) { return value != 0; }))
            return false;
        std::fill(begin, end, 1);
        while (firstFree < used.size() && used[firstFree])
            ++firstFree;
        return true;
    }

    void release(unsigned char *p, std::size_t units)
    {
        if (!dedicated) {
            const std::size_t start = std::size_t(p - data) / Unit;
            std::fill_n(used.begin() + start, units, 0);
            firstFree = std::min(firstFree, start);
        }
    }
};

std::size_t allocationBytes(std::size_t bytes)
{
    const auto total = roundUp(std::max<std::size_t>(1, bytes), Unit);
    if (total > std::size_t(std::numeric_limits<std::ptrdiff_t>::max()))
        throw std::bad_alloc();
    return total;
}

using Regions = std::list<Region>;

struct Allocation {
    Regions::iterator region;
    std::size_t bytes;
};

class Pool {
public:
    std::mutex mutex;
    Regions regions;
    // Keep allocator control data outside caller-accessible mappings.
    // The table contains addresses and lengths, never secret payloads.
    std::unordered_map<const void *, Allocation> allocations;
    bool active = false;
    bool lockedReserve = false;
    std::size_t unlockedLive = 0;
};

// The control object has process lifetime; deinit releases all idle mappings.
// Live SecureArray/BigInteger objects may outlive an Initializer. Their retired
// mappings stay valid until the last allocation is freed.
Pool &pool()
{
    static Pool *const instance = new Pool;
    return *instance;
}
}

void secureMemoryInit(int preallocKiB)
{
    auto &p = pool();
    std::lock_guard<std::mutex> guard(p.mutex);
    if (p.active)
        return;
    const auto kb = std::size_t(std::max(64, preallocKiB));
    if (kb > std::numeric_limits<std::size_t>::max() / 1024)
        throw std::bad_alloc();
    p.regions.emplace_back(kb * 1024, false, true);
    auto reserve = std::prev(p.regions.end());
    // A smaller locked reserve is preferable to a larger pageable one,
    // especially before dropping privileges. Keep the original mapping
    // only if no smaller reserve can be locked.
    const auto page = pageSize();
    if (!reserve->locked) {
        for (auto pages = reserve->size / page / 2; pages != 0; pages /= 2) {
            try {
                p.regions.emplace_back(pages * page, false, true);
            } catch (const std::bad_alloc &) {
                continue;
            }
            auto smaller = std::prev(p.regions.end());
            if (smaller->locked) {
                p.regions.erase(reserve);
                reserve = smaller;
                break;
            }
            p.regions.erase(smaller);
        }
    }
    reserve->reserve = true;
    p.lockedReserve = reserve->locked;
    p.active = true;
}

void secureMemoryDeinit()
{
    auto &p = pool();
    std::lock_guard<std::mutex> guard(p.mutex);
    p.active = false;
    p.lockedReserve = false;
    for (auto it = p.regions.begin(); it != p.regions.end();) {
        if (it->live == 0) {
            it = p.regions.erase(it);
        } else {
            it->retired = true;
            it->reserve = false;
            ++it;
        }
    }
}

bool secureMemoryAvailable()
{
    auto &p = pool();
    std::lock_guard<std::mutex> guard(p.mutex);
    return p.active && p.lockedReserve && p.unlockedLive == 0;
}

void *secureAllocate(std::size_t bytes)
{
    const auto total = allocationBytes(bytes);
    const auto units = total / Unit;
    auto &p = pool();
    std::lock_guard<std::mutex> guard(p.mutex);
    auto region = p.regions.end();
    unsigned char *slot = nullptr;
    // Prefer existing locked storage, then try new locked pages before
    // using an existing pageable region. Never relabel previously pageable
    // memory as secure: locking it cannot undo earlier exposure to swap.
    for (auto it = p.regions.begin(); it != p.regions.end(); ++it) {
        if (it->locked && (slot = it->take(units))) {
            region = it;
            break;
        }
    }

    if (region == p.regions.end()) {
        const bool direct = total > Slab / 2 || !p.active;
        p.regions.emplace_back(direct ? total : Slab, direct, p.active);
        auto candidate = std::prev(p.regions.end());
        // If locking a slab exceeded the OS budget, a smaller dedicated
        // mapping may still fit.
        if (p.active && !candidate->locked && !direct && roundUp(total, pageSize()) < candidate->size) {
            // The smaller mapping is an optional improvement. Keep the
            // usable candidate if the additional allocation itself fails.
            try {
                p.regions.emplace_back(total, true, true);
                auto smaller = std::prev(p.regions.end());
                if (smaller->locked) {
                    p.regions.erase(candidate);
                    candidate = smaller;
                } else {
                    p.regions.erase(smaller);
                }
            } catch (const std::bad_alloc &) {
            }
        }

        if (!candidate->locked) {
            for (auto it = p.regions.begin(); it != p.regions.end(); ++it) {
                if (it != candidate && !it->locked && (slot = it->take(units))) {
                    region = it;
                    break;
                }
            }
        }

        if (region != p.regions.end()) {
            p.regions.erase(candidate);
        } else {
            region = candidate;
            slot = region->dedicated ? region->data : region->take(units);
        }
    }
    if (!slot)
        qFatal("QCA: secure memory pool invariant violated");

    try {
        if (!p.allocations.emplace(slot, Allocation { region, bytes }).second)
            qFatal("QCA: duplicate secure memory allocation");
    } catch (...) {
        // Insertion can allocate ordinary heap memory. Roll back the
        // reserved slots (no payload has been exposed to the caller).
        region->release(slot, units);
        if (region->live == 0 && !region->reserve)
            p.regions.erase(region);
        throw;
    }

    ++region->live;
    if (!region->locked)
        ++p.unlockedLive;
    return slot;
}

bool secureResizeInPlace(void *ptr, std::size_t bytes)
{
    const auto total = allocationBytes(bytes);
    auto &p = pool();
    std::lock_guard<std::mutex> guard(p.mutex);
    auto it = p.allocations.find(ptr);
    if (it == p.allocations.end())
        qFatal("QCA: invalid secure memory allocation");
    auto &allocation = it->second;
    const auto region = allocation.region;
    const auto oldTotal = allocationBytes(allocation.bytes);
    auto *slot = static_cast<unsigned char *>(ptr);
    // Dedicated mappings retain their capacity until release. Slab
    // allocations may grow only into adjacent, currently unused slots.
    if (total > oldTotal) {
        if (region->dedicated) {
            if (total > region->size)
                return false;
        } else if (!region->extend(slot + oldTotal, (total - oldTotal) / Unit)) {
            return false;
        }
    }
    if (bytes < allocation.bytes)
        secureWipe(slot + bytes, oldTotal - bytes);
    if (total < oldTotal)
        region->release(slot + total, (oldTotal - total) / Unit);
    allocation.bytes = bytes;
    return true;
}

std::size_t secureAllocationSize(const void *p) noexcept
{
    if (!p)
        return 0;
    auto &state = pool();
    std::lock_guard<std::mutex> guard(state.mutex);
    const auto it = state.allocations.find(p);
    if (it == state.allocations.end())
        qFatal("QCA: invalid secure memory allocation");
    return it->second.bytes;
}

void secureFree(void *ptr) noexcept
{
    if (!ptr)
        return;
    auto &p = pool();
    std::lock_guard<std::mutex> guard(p.mutex);
    const auto it = p.allocations.find(ptr);
    if (it == p.allocations.end())
        qFatal("QCA: invalid secure memory allocation");
    const auto region = it->second.region;
    const auto total = allocationBytes(it->second.bytes);
    auto *slot = static_cast<unsigned char *>(ptr);
    secureWipe(slot, total);
    region->release(slot, total / Unit);
    p.allocations.erase(it);
    if (!region->locked)
        --p.unlockedLive;
    if (--region->live == 0 && !region->reserve)
        p.regions.erase(region);
}

} // namespace QCA
