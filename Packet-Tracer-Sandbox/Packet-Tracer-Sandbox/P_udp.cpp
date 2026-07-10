#include "P_udp.h"
#include <iomanip>
#include <cstring>
#if defined(_WIN32)
#include <winsock2.h>
#else
#include <arpa/inet.h>
#endif

P_udp::P_udp(const u_char* pkt_data)
{
	std::memcpy(&_header, pkt_data, sizeof(udp_header));
}

P_udp::~P_udp() = default;

size_t P_udp::getHeaderLength() const
{
	return 8;
}

uint16_t P_udp::getSrcPort() const
{
	return ntohs(_header.srcPort);
}

uint16_t P_udp::getDstPort() const
{
	return ntohs(_header.dstPort);
}

uint16_t P_udp::getLength() const
{
	return ntohs(_header.length);
}

uint16_t P_udp::getChecksum() const
{
	return ntohs(_header.checksum);
}

void P_udp::print() const
{
	std::cout << "UDP Header:" << std::endl;
	std::cout << "  Source Port: " << getSrcPort() << std::endl;
	std::cout << "  Destination Port: " << getDstPort() << std::endl;
	std::cout << "  Length: " << getLength() << std::endl;
	std::cout << "  Checksum: 0x" << std::hex << std::setw(4) << std::setfill('0') << getChecksum() << std::dec << std::endl;
}

std::string P_udp::getProtocolString() const 
{
	return "udp";
}
