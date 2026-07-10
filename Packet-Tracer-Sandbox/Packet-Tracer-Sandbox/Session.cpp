#include "Session.h"


Session::Session(){}
Session::~Session(){}
void Session::addPacket(std::unique_ptr<Packet> p)
{
	_packets.push_back(move(p));
}
void Session::printPacket(int index) const
{
	_packets[index].get()->print();
}
void Session::printPacketDesc(int index) const
{
	_packets[index].get()->printDesc();
}
size_t Session::getVectorSize() const
{
	return _packets.size();
}
