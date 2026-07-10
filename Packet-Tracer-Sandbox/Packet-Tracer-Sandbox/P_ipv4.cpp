#include "P_ipv4.h"
#include <iomanip>

P_ipv4::P_ipv4(u_char* pkt_data)
{
    // the network allways puts the biggest number in the first byte - but the cpu allways puts the smallest number in the first byte 
    // this will cuase data that needs to look like this in hex 08 00 look like this to the cumputer 00 08 which is a diffrent data then intended
    // so we need to flip the bytes that the network givs us so the computer would understand it as intended


	std::memcpy(&_header, pkt_data, sizeof(ipv4_header));
    // we dont need to flip the version_ihl because its only one byte so it will be the same if we flip

    _version = _header.version_ihl >> 4; // this pushes 4 zeros to the byte leaving only the version bytes from the left side
    _ihl = (_header.version_ihl & 0b00001111); // this is like a subnet musk - after the 0b that tell the computer that these are bits
    // if the bit is 0 the original bit is set to zero and if 1 the original bit stays the same

    uint16_t real_flags_fo = ntohs(_header.flags_fregmentOffset);

    _flags = (real_flags_fo >> 13);
    _fragmentOffset = (real_flags_fo & 0b0001111111111111);


}
P_ipv4::~P_ipv4() = default;

//return the number of bytes of the ipv4 header 
size_t P_ipv4::getHeaderLength() const 
{
    return _ihl * 4;
}
void P_ipv4::print() const
{
    std::cout << "IPv4 Header:" << std::endl;
    std::cout << "  Version: " << (int)getVersion() << std::endl;
    std::cout << "  Header Length: " << getHeaderLength() << " bytes" << std::endl;
    std::cout << "  Type of Service: " << (int)getTos() << std::endl;
    std::cout << "  Total Length: " << getTotalLength() << std::endl;
    std::cout << "  Identification: 0x" << std::hex << getIdentification() << std::dec << " (" << getIdentification() << ")" << std::endl;
    std::cout << "  Flags: " << getFlagsString() << std::endl;
    std::cout << "  Fragment Offset: " << getFragmentOffset() << std::endl;
    std::cout << "  Time to Live: " << (int)getTtl() << std::endl;
    std::cout << "  Protocol: " << (int)getProtocol() << std::endl;
    std::cout << "  Header Checksum: 0x" << std::hex << std::setw(4) << std::setfill('0') << getChecksum() << std::dec << std::endl;
    
    const uint8_t* src = getSrcIp();
    std::cout << "  Source IP: " << (int)src[0] << "." << (int)src[1] << "." << (int)src[2] << "." << (int)src[3] << std::endl;
    
    const uint8_t* dst = getDstIp();
    std::cout << "  Destination IP: " << (int)dst[0] << "." << (int)dst[1] << "." << (int)dst[2] << "." << (int)dst[3] << std::endl;
}
uint8_t P_ipv4::getVersion() const
{
    return this->_version;
}

uint8_t P_ipv4::getFlags() const
{
    return this->_flags;
}
std::string P_ipv4::getFlagsString() const
{
    switch (this->_flags)
    {
    case 2:  return "Don't Fragment (DF)";
    case 1:  return "More Fragments (MF)";
    case 0:  return "None (or Last Fragment)";
    default: return "Unknown/Reserved";
    }

}
uint16_t P_ipv4::getFragmentOffset() const
{
    return this->_fragmentOffset;
}

uint8_t P_ipv4::getTos() const
{
    return this->_header.tos;
}
uint8_t P_ipv4::getTtl() const
{
    return this->_header.ttl;
}
uint8_t P_ipv4::getProtocol() const
{
    return this->_header.protocol;
}

uint16_t P_ipv4::getTotalLength() const
{
    return ntohs(this->_header.totalLength);
}
uint16_t P_ipv4::getIdentification() const
{
    return ntohs(this->_header.Identification);//custom id for each packet so fragments can be reassembled later
}
uint16_t P_ipv4::getChecksum() const
{
    return ntohs(this->_header.checksum);
}

const uint8_t* P_ipv4::getSrcIp() const
{
    return this->_header.srcIp;
}
const uint8_t* P_ipv4::getDstIp() const
{
    return this->_header.dstIp;
}
std::string P_ipv4::getProtocolString() const
{
    return "ipv4";
}
