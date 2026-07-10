#include "P_ethernet2.h"
#include <iomanip>

P_ethernet2::P_ethernet2(u_char* pkt_data)
{
	std::memcpy(&_header, pkt_data, sizeof(eth_header));
}

P_ethernet2::~P_ethernet2() = default;

size_t P_ethernet2::getHeaderLength() const
{
	return 14;
}
void P_ethernet2::print() const
{
	std::cout << "Ethernet II Header:" << std::endl;
	std::cout << "  Destination MAC: ";
	const uint8_t* dst = getDstMac();//mac address is 6 bytes and uint8_t is 1 byte so we loop on each byte
	for (int i = 0; i < 6; ++i) {
		std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)dst[i];// setw is set width and combind with set fill if the byte is 9 for example it will cout 09
		if (i < 5) std::cout << ":";
	}
	std::cout << std::dec << std::endl;//resets to decimal 

	std::cout << "  Source MAC: ";
	const uint8_t* src = getSrcMac();
	for (int i = 0; i < 6; ++i) {
		std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)src[i];// same over here
		if (i < 5) std::cout << ":";
	}
	std::cout << std::dec << std::endl;

	std::cout << "  EtherType: 0x" << std::hex << std::setw(4) << std::setfill('0') << getEthertype() << std::dec << std::endl;
}

// getters

const uint8_t* P_ethernet2::getDstMac() const
{
	return this->_header.dstMac;
}
const uint8_t* P_ethernet2::getSrcMac() const
{
	return this->_header.srcMac;
}
uint16_t P_ethernet2::getEthertype() const
{
	return ntohs(this->_header.ethertype);
}
std::string P_ethernet2::getProtocolString() const 
{
	return "ethernet II";
}
