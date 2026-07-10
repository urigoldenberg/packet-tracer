#pragma once
#include "Protocol.h"
#include <pcap.h>
#include <cstring> // for mem copy
#include <iostream>

#pragma comment(lib, "Ws2_32.lib")


#pragma pack(push,1) // ensures that no padding is added to the struct
struct ipv4_header
{
	uint8_t version_ihl;// ipv4 or ipv6 --- ip header length 
	uint8_t tos;// type of service - prioritize specific packets
	uint16_t totalLength; // header + data
	uint16_t Identification; // A unique ID used to identify fragments of the same original packet.
	uint16_t flags_fregmentOffset;
	uint8_t ttl;         // time to live
	uint8_t protocol;    //  which protocol used in layer 4
	uint16_t checksum;   // checksum
	uint8_t srcIp[4];   // source ip
	uint8_t dstIp[4];   // destenation ip

};
#pragma pack(pop)

class P_ipv4 : public Protocol
{
private:
	ipv4_header _header;

	// they are not full bytes so i need to dived them in the ctor and then create a new field
	uint8_t _version;
	uint8_t _ihl;
	uint8_t _flags;
	uint16_t _fragmentOffset;


public:
	P_ipv4(u_char* pkt_data);
	~P_ipv4();
	size_t getHeaderLength() const override;
	void print() const override;

	uint8_t getVersion() const;
	uint8_t getFlags() const;
	std::string getFlagsString() const;
	uint16_t getFragmentOffset() const;

	uint8_t getTos() const;
	uint8_t getTtl() const;
	uint8_t getProtocol() const;

	uint16_t getTotalLength() const;
	uint16_t getIdentification() const;
	uint16_t getChecksum() const;

	const uint8_t* getSrcIp() const;
	const uint8_t* getDstIp() const;
	std::string getProtocolString() const override;

};
