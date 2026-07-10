#pragma once
#include "Protocol.h"
#include <pcap.h>
#include <cstring>
#include <string>

#pragma pack(push, 1)
struct arp_header
{
	uint16_t hardwareType;
	uint16_t protocolType;
	uint8_t hardwareLen;
	uint8_t protocolLen;
	uint16_t operation;
	uint16_t senderMac[3];
	uint32_t senderIp;
	uint16_t targetMac[3];
	uint32_t trgetIp;
};
#pragma pack(pop)

class P_arp : public Protocol
{
private:
	arp_header _header;

public:
	P_arp(const u_char* pkt_data);
	~P_arp();
	
	size_t getHeaderLength() const override;
	void print() const override;
	std::string getProtocolString() const override;

	uint16_t getHardwareType() const;
	uint16_t getProtocolType() const;
	uint8_t getHardwareLen() const;
	uint8_t getProtocolLen() const;
	uint16_t getOperation() const;
	const uint16_t* getSenderMac() const;
	uint32_t getSenderIp() const;
	const uint16_t* getTargetMac() const;
	uint32_t getTargetIp() const;
};