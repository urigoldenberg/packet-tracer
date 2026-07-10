#include "P_arp.h"
#include <iostream>
#include <iomanip>
#include <WinSock2.h>

#pragma comment(lib, "Ws2_32.lib")

P_arp::P_arp(const u_char* pkt_data)
{
	std::memcpy(&_header, pkt_data, sizeof(arp_header));
}

P_arp::~P_arp() = default;

size_t P_arp::getHeaderLength() const
{
	return sizeof(arp_header);
}

void P_arp::print() const
{
	std::cout << "ARP Header:" << std::endl;
	std::cout << "  Hardware Type: " << getHardwareType() << std::endl;
	std::cout << "  Protocol Type: 0x" << std::hex << std::setw(4) << std::setfill('0') << getProtocolType() << std::dec << std::endl;
	std::cout << "  Hardware Length: " << (int)getHardwareLen() << std::endl;
	std::cout << "  Protocol Length: " << (int)getProtocolLen() << std::endl;
	std::cout << "  Operation: " << getOperation() << std::endl;
	
	const uint16_t* sMac = getSenderMac();
	const uint8_t* sm = reinterpret_cast<const uint8_t*>(sMac);
	std::cout << "  Sender MAC: " << std::hex << std::setw(2) << std::setfill('0') << (int)sm[0] << ":" 
	          << std::setw(2) << std::setfill('0') << (int)sm[1] << ":" 
	          << std::setw(2) << std::setfill('0') << (int)sm[2] << ":" 
	          << std::setw(2) << std::setfill('0') << (int)sm[3] << ":" 
	          << std::setw(2) << std::setfill('0') << (int)sm[4] << ":" 
	          << std::setw(2) << std::setfill('0') << (int)sm[5] << std::dec << std::endl;
	
	uint32_t sIp = getSenderIp();
	std::cout << "  Sender IP: " << ((sIp >> 24) & 0xFF) << "." << ((sIp >> 16) & 0xFF) << "." 
	          << ((sIp >> 8) & 0xFF) << "." << (sIp & 0xFF) << std::endl;

	const uint16_t* tMac = getTargetMac();
	const uint8_t* tm = reinterpret_cast<const uint8_t*>(tMac);
	std::cout << "  Target MAC: " << std::hex << std::setw(2) << std::setfill('0') << (int)tm[0] << ":" 
	          << std::setw(2) << std::setfill('0') << (int)tm[1] << ":" 
	          << std::setw(2) << std::setfill('0') << (int)tm[2] << ":" 
	          << std::setw(2) << std::setfill('0') << (int)tm[3] << ":" 
	          << std::setw(2) << std::setfill('0') << (int)tm[4] << ":" 
	          << std::setw(2) << std::setfill('0') << (int)tm[5] << std::dec << std::endl;

	uint32_t tIp = getTargetIp();
	std::cout << "  Target IP: " << ((tIp >> 24) & 0xFF) << "." << ((tIp >> 16) & 0xFF) << "." 
	          << ((tIp >> 8) & 0xFF) << "." << (tIp & 0xFF) << std::endl;
}

std::string P_arp::getProtocolString() const
{
	return "arp";
}

uint16_t P_arp::getHardwareType() const
{
	return ntohs(_header.hardwareType);
}

uint16_t P_arp::getProtocolType() const
{
	return ntohs(_header.protocolType);
}

uint8_t P_arp::getHardwareLen() const
{
	return _header.hardwareLen;
}

uint8_t P_arp::getProtocolLen() const
{
	return _header.protocolLen;
}

uint16_t P_arp::getOperation() const
{
	return ntohs(_header.operation);
}

const uint16_t* P_arp::getSenderMac() const
{
	return _header.senderMac;
}

uint32_t P_arp::getSenderIp() const
{
	return ntohl(_header.senderIp);
}

const uint16_t* P_arp::getTargetMac() const
{
	return _header.targetMac;
}

uint32_t P_arp::getTargetIp() const
{
	return ntohl(_header.trgetIp);
}
