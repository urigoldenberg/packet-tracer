#include "P_tcp.h"
#include <iomanip>

P_tcp::P_tcp(const u_char* pkt_data)
{
	
	std::memcpy(&_header, pkt_data, sizeof(tcp_header));

	//  i explaind this in ipv4 class ctor
	uint16_t real_lrf = ntohs(_header.len_reserved_flags);
	_len = (real_lrf >> 12);
	_reserved = (real_lrf >> 9) & 0x07;
	_flags = (real_lrf & 0x01FF);

	

	size_t optionsBytes = this->getHeaderLength() - 20;

	if (optionsBytes > 0)
	{
		
		pkt_data += 20;

		_options.assign(pkt_data, pkt_data + optionsBytes);
	}
}
P_tcp::~P_tcp() = default;

size_t P_tcp::getHeaderLength() const
{
	return _len * 4;
}



uint16_t P_tcp::getSrcPort() const
{
	return ntohs(_header.srcPort);
}
uint16_t P_tcp::getDstPort() const
{
	return ntohs(_header.dstPort);
}
uint16_t P_tcp::getWindowSize() const
{
	return ntohs(_header.windowSize);
}
uint16_t P_tcp::getChecksum() const
{
	return ntohs(_header.checksum);
}
uint16_t P_tcp::getUrgPtr() const
{
	return ntohs(_header.urgPtr);
}

uint32_t P_tcp::getSeqNum() const
{
	return ntohl(_header.seqNum);
}
uint32_t P_tcp::getAckNum() const
{
	return ntohl(_header.ackNum);
}

uint8_t P_tcp::getLen() const
{
	return _len;
}
uint8_t P_tcp::getReserved() const
{
	return _reserved;
}
uint16_t P_tcp::getFlags() const
{
	return _flags;
}


const std::vector<uint8_t>& P_tcp::getOptions() const
{
	return _options;
}
std::string P_tcp::getFlagsString() const
{
	std::string s = "";
	const uint8_t FLAG_FIN = 0b00000001; // 0000 0001
	const uint8_t FLAG_SYN = 0b00000010; // 0000 0010
	const uint8_t FLAG_RST = 0b00000100; // 0000 0100
	const uint8_t FLAG_PSH = 0b00001000; // 0000 1000
	const uint8_t FLAG_ACK = 0b00010000; // 0001 0000
	const uint8_t FLAG_URG = 0b00100000; // 0010 0000

	if (this->_flags & FLAG_FIN) {
		s += "FIN, ";
	}
	if (this->_flags & FLAG_SYN) {
		s += "SYN, ";
	}
	if (this->_flags & FLAG_RST) {
		s += "RST, ";
	}
	if (this->_flags & FLAG_PSH) {
		s += "PSH, ";
	}
	if (this->_flags & FLAG_ACK) {
		s += "ACK, ";
	}
	if (this->_flags & FLAG_URG) {
		s += "URG, ";
	}

	// If the string isn't empty, it will end with ", "
	// We call pop_back() twice to remove the space, then the comma.
	if (!s.empty()) {
		s.pop_back();
		s.pop_back();
	}
	return s;
}
void P_tcp::print() const
{
	std::cout << "TCP Header:" << std::endl;
	std::cout << "  Source Port: " << getSrcPort() << std::endl;
	std::cout << "  Destination Port: " << getDstPort() << std::endl;
	std::cout << "  Sequence Number: " << getSeqNum() << std::endl;
	std::cout << "  Acknowledgment Number: " << getAckNum() << std::endl;
	std::cout << "  Header Length: " << getHeaderLength() << " bytes" << std::endl;
	std::cout << "  Flags: " << getFlagsString() << std::endl;
	std::cout << "  Window Size: " << getWindowSize() << std::endl;
	std::cout << "  Checksum: 0x" << std::hex << std::setw(4) << std::setfill('0') << getChecksum() << std::dec << std::endl;
	std::cout << "  Urgent Pointer: " << getUrgPtr() << std::endl;
}
std::string P_tcp::getProtocolString() const 
{
	return "tcp [" + getFlagsString()+"]";
}
;
