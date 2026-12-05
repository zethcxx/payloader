#pragma once

#define local     static

#define let       const auto
#define var       auto
#define expr      constexpr auto
#define compinit  constinit auto

#define func      auto
#define fold      constexpr
#define comptime  consteval auto

#define must_use  [[nodiscard]]
#define unused    [[maybe_unused]]

#define loop        for (;;)
#define until(c)    while (not (c))
#define unless(c)   if (not (c))
