// ---------------------------------------------------------------------------------------------- //
                                      export module utils;
// ---------------------------------------------------------------------------------------------- //

import lbyte.stx ;
import winstructs;

using namespace lbyte::stx;
using namespace lbyte::stx::seq;
using namespace win;

#include "macros.hpp"

export template<typename T>
inline func get_peb() {
    ptr<T> peb;
    asm volatile( "mov %0, gs:[0x60]" : "=r"(peb));
    return peb;
}

export must_use
inline func ldr_entry(ptr<LIST_ENTRY> links)
{
    return links[-0x10, 1].as_p<LDR_DATA_TABLE_ENTRY>();
}

export template<usize N> must_use
inline func module_entry(ptr<PEB> peb)
{
    var entry = peb->Ldr->InMemoryOrderModuleList.Flink;
    for ( unused let &&i : range<usize>(N) )
        entry = entry->Flink;

    return ldr_entry(entry);
}


export struct FnvHash
{
    private:
        local expr BASIS = 0xABEDB10Cu;
        local expr PRIME = 0x01000193u;

        must_use local fold func update( u32 current_hash, u8 byte ) -> u32 {
            return ( current_hash ^ byte ) * PRIME;
        }

        template<ct::fixed_string str>
        must_use local fold func static_hash() -> u32 {
            var hash = BASIS;
            for ( var idx : range<usize>(str.size()) )
                hash = update(hash, scast<u8>(str[idx]));

            return hash;
        }

    public:

        must_use local func cstr(const u8* str, usize size = 0) -> u32 {
            var hash = BASIS;

            if (size == 0)
                while (*str)
                    hash = update(hash, *str++);
            else
                for ( let &&i : range<usize>( size ))
                    hash = update(hash, str[i]);

            return hash;
        }

        template<ct::fixed_string Str>
        local expr str = static_hash<Str>();
};

