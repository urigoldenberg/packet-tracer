#pragma once
#include "Packet.h"
class Session
{
private:
	std::vector<std::unique_ptr<Packet>> _packets;
public:
	Session();
	~Session();
	void addPacket(std::unique_ptr<Packet> p);
	void printPacket(int index) const;
	size_t getVectorSize() const;
	void printPacketDesc(int index) const;
	
};