#pragma once
#include "Protocol.h"
#include <iostream>
#include <pcap.h>


class P_ethernet2: public Protocol
{
private:
#pragma pack(push, 1) // ai : Critical: prevents the compiler from adding padding bytes - uri: because struct add bytes to make a word
	struct eth_header
	{
		
		uint8_t dstMac[6]; //usin uint8_t to get one byte because int on a 32 bit system is 4 bytes so on a 8 bit one it will be 1 byte
		uint8_t srcMac[6];
		uint16_t ethertype;
	};
	eth_header _header;
#pragma pack(pop)
public:
	P_ethernet2(u_char* pkt_data);
	~P_ethernet2();
	size_t getHeaderLength() const override;
	void print() const override;
	const uint8_t* getDstMac() const;
	const uint8_t* getSrcMac() const;
	uint16_t getEthertype() const;
	std::string getProtocolString() const override;
};