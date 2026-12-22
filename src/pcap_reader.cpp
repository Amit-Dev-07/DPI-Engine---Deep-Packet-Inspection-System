#include "pcap_reader.h"
#include <iostream>

static_assert(sizeof(PacketAnalyzer::PcapGlobalHeader) == 24);
static_assert(sizeof(PacketAnalyzer::PcapPacketHeader) == 16);

namespace PacketAnalyzer {

// Magic numbers for PCAP files
constexpr uint32_t PCAP_MAGIC_NATIVE = 0xa1b2c3d4;  // Native byte order
constexpr uint32_t PCAP_MAGIC_SWAPPED = 0xd4c3b2a1; // Swapped byte order

PcapReader::~PcapReader() {
    close();
}

bool PcapReader::fail(const char* message) {
    failed_ = true;
    close();
    std::cerr << "[PCAP_ERROR] " << message << std::endl;
    return false;
}

bool PcapReader::open(const std::string& filename) {
    close();
    failed_ = false;
    file_.open(filename, std::ios::binary);
    if (!file_) return fail("Cannot open the input capture.");
    if (!file_.read(reinterpret_cast<char*>(&global_header_), sizeof(global_header_))) {
        return fail("Incomplete PCAP global header.");
    }

    const auto magic = global_header_.magic_number;
    if (magic != PCAP_MAGIC_NATIVE && magic != PCAP_MAGIC_SWAPPED) {
        return fail("Expected classic PCAP with microsecond timestamps.");
    }
    needs_byte_swap_ = magic == PCAP_MAGIC_SWAPPED;
    global_header_.magic_number = PCAP_MAGIC_NATIVE;
    global_header_.version_major = maybeSwap16(global_header_.version_major);
    global_header_.version_minor = maybeSwap16(global_header_.version_minor);
    global_header_.snaplen = maybeSwap32(global_header_.snaplen);
    global_header_.network = maybeSwap32(global_header_.network);
    global_header_.thiszone = 0;
    global_header_.sigfigs = 0;

    if (global_header_.version_major != 2 || global_header_.version_minor != 4) {
        return fail("Only PCAP version 2.4 is supported.");
    }
    if (!global_header_.snaplen) return fail("PCAP snapshot length must be positive.");
    if (global_header_.network != 1) return fail("Only Ethernet captures are supported.");

    std::cout << "Opened PCAP file: " << filename << std::endl;
    std::cout << "  Version: " << global_header_.version_major << "." 
              << global_header_.version_minor << std::endl;
    std::cout << "  Snaplen: " << global_header_.snaplen << " bytes" << std::endl;
    std::cout << "  Link type: " << global_header_.network 
              << (global_header_.network == 1 ? " (Ethernet)" : "") << std::endl;
    
    return true;
}

void PcapReader::close() {
    if (file_.is_open()) {
        file_.close();
    }
    needs_byte_swap_ = false;
}

bool PcapReader::readNextPacket(RawPacket& packet) {
    if (!file_.is_open()) return fail("Capture is not open.");
    file_.read(reinterpret_cast<char*>(&packet.header), sizeof(packet.header));
    if (!file_) {
        if (file_.bad()) return fail("Could not read the capture.");
        if (file_.eof() && file_.gcount() == 0) return false;
        return fail("Truncated PCAP packet header.");
    }

    // Swap bytes if needed
    if (needs_byte_swap_) {
        packet.header.ts_sec = maybeSwap32(packet.header.ts_sec);
        packet.header.ts_usec = maybeSwap32(packet.header.ts_usec);
        packet.header.incl_len = maybeSwap32(packet.header.incl_len);
        packet.header.orig_len = maybeSwap32(packet.header.orig_len);
    }
    
    const auto length = packet.header.incl_len;
    if (packet.header.ts_usec >= 1000000) return fail("Invalid PCAP timestamp.");
    if (length == 0 || length > global_header_.snaplen || length > packet.header.orig_len ||
        length > 65535) {
        return fail("Invalid or unsupported PCAP packet length.");
    }
    packet.data.resize(length);
    if (!file_.read(reinterpret_cast<char*>(packet.data.data()), length)) {
        return fail("Truncated PCAP packet data.");
    }

    return true;
}

uint16_t PcapReader::maybeSwap16(uint16_t value) {
    if (!needs_byte_swap_) return value;
    return ((value & 0xFF00) >> 8) | ((value & 0x00FF) << 8);
}

uint32_t PcapReader::maybeSwap32(uint32_t value) {
    if (!needs_byte_swap_) return value;
    return ((value & 0xFF000000) >> 24) |
           ((value & 0x00FF0000) >> 8)  |
           ((value & 0x0000FF00) << 8)  |
           ((value & 0x000000FF) << 24);
}

} // namespace PacketAnalyzer
