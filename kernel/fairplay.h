// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace idroid::fairplay {

constexpr uint32_t kIOReturnSuccess     = 0x00000000u;
constexpr uint32_t kIOReturnBadArgument = 0xe00002c2u;
constexpr uint32_t kIOReturnUnsupported = 0xe00002c7u;
constexpr uint32_t kIOReturnNoSpace     = 0xe00002dbu;

constexpr uint32_t kStatusWordSize      = 4;
constexpr uint32_t kIdentitySize        = 104;
constexpr uint32_t kScopedSize          = 140;
constexpr uint32_t kHwInfoSize          = 24;
constexpr uint32_t kDeviceTypeWireSize  = 16;
constexpr uint32_t kProvisioningFrame   = 144;

bool init(const char* model = nullptr);

uint32_t call(uint32_t selector, const std::vector<uint8_t>& inband,
              uint32_t* inband_out, std::vector<uint8_t>* obytes);

bool find_dyld_inject(const char* guest_path, std::string* out_libs);

bool is_apple_services_binary(const char* guest_path);

bool self_test();

}
