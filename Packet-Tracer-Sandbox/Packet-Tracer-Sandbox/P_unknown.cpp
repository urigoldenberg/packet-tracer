#include "P_unknown.h"

P_unknown::P_unknown() = default;
P_unknown::~P_unknown() = default;

size_t P_unknown::getHeaderLength() const
{
	return 0;
}

void P_unknown::print() const
{
	std::cout << "unknown protocol" << std::endl;
}
std::string P_unknown::getProtocolString() const
{
	return "unknown";
}

