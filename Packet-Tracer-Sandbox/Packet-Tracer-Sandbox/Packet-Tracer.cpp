#include <iostream>
#include <pcap.h>
#include <ctime>
#include "P_ethernet2.h"
#include "P_ipv4.h"
#include "P_tcp.h"
#include "Session.h"
#include <thread>
static bool t_finished = false;

void stop(pcap_t* adhandle)
{
    system("PAUSE");//waits until enter is pressed
    pcap_breakloop(adhandle);


}
void packet_handler(u_char* param,const struct pcap_pkthdr* header,const u_char* pkt_data);
struct parameters
{
    Session* sesh;
    int index;
    int link_type;
};
std::string epochToLocalTime(std::time_t epochTime);
void startSniffing(pcap_t*& adhandle, parameters& params)
{
    std::thread t_stop(stop, adhandle);
    std::this_thread::sleep_for(std::chrono::seconds(2));
    std::cout << std::endl;
    std::thread t_sniff(pcap_loop, adhandle, 100000000000000000, packet_handler, reinterpret_cast<u_char*>(&params));

    t_stop.join();
    t_sniff.detach();
}
void displayPacket(pcap_t*& adhandle,parameters& params)
{
    int packet_to_print = 0;
    std::cout << "which packet to print?: ";
    std::cin >> packet_to_print;
    if(packet_to_print>=0 && packet_to_print<params.sesh->getVectorSize())
    params.sesh->printPacket(packet_to_print);
    std::cout << std::endl;
    system("PAUSE");//waits until enter is pressed
}
int main()
{
    pcap_if_t* alldevs;//all network card
    pcap_if_t* d;// loop devices
    int inum;
    int i = 0;
    pcap_t* adhandle;
    char errbuf[PCAP_ERRBUF_SIZE];
    Session s;
    parameters params;
    bool out = false;
    std::string exit_str;

    
    // Retrieve the device list on the pc
    if (pcap_findalldevs_ex(PCAP_SRC_IF_STRING,NULL, &alldevs, errbuf) == -1)
    {
        std::cout << stderr << "Error in pcap_findalldevs: " << errbuf << std::endl;
        exit(1);
    }

    // Print the list
    for (d = alldevs; d; d = d->next)
    {
        std::cout << ++i << ". " << d->next << std::endl;
        if (d->description)
        {
            std::cout << d->description << std::endl;
        }
        else
        {
            std::cout << "No description available" << std::endl;
        }
            
    }

    if (i == 0)
    {
        std::cout << '\n' << "No interfaces found! Make sure Npcap is installed." << std::endl;
        exit(-1);
    }
    std::cout << "Enter the interface number (1-" << i << ")" << std::endl;
    std::cin >> inum;
    if (inum < 1 || inum > i)
    {
        std::cout << '\n' << "Interface number out of range."<<std::endl;
        /* Free the device list */
        pcap_freealldevs(alldevs);
        exit(-1);
    }

    /* Jump to the selected adapter */
    for (d = alldevs, i = 0; i < inum - 1;d = d->next, i++);

    /* Open the device */
    if ((adhandle = pcap_open(d->name, // name of the device
        65536, // portion of the packet to capture
        // 65536 guarantees that the whole packet will
        // be captured on all the link layers
        PCAP_OPENFLAG_PROMISCUOUS, // promiscuous mode
        10, // read timeout
        NULL, // authentication on the remote machine
        errbuf // error buffer
    )) == NULL)
    {

        std::cout << stderr << '\n' << "Unable to open the adapter "<< d->name << "is not supported by Npcap"<<std::endl;
        //Free the device list 
        pcap_freealldevs(alldevs);
        return -1;
    }

    std::cout << '\n' << "listening on " << d->description << std::endl;
    int link_type = pcap_datalink(adhandle);//link type is ethernet or wifi
    std::cout << "Data Link Type : " << link_type << std::endl;
    params.index = 0;
    params.link_type = link_type;
    params.sesh = &s;
    /* At this point, we don't need any more the device list. Free it */
    pcap_freealldevs(alldevs);





    while (!out)
    {
        std::cout << "\n=== Packet Tracer Menu ===\n";
        std::cout << "1. Start Sniffing\n";
        std::cout << "2. Print the description of a specific packet\n";
        std::cout << "3. Exit\n";
        std::cout << "Enter your choice: ";
        
        int choice;
        std::cin >> choice;

        switch (choice)
        {
            case 1:
                startSniffing(adhandle, params);
                break;
            case 2:
            {
                int packet_to_print = 0;
                std::cout << "Which packet to print?: ";
                std::cin >> packet_to_print;
                s.printPacket(packet_to_print);
                std::cout << std::endl;
                system("PAUSE"); // waits until enter is pressed
                break;
            }
            case 3:
                out = true;
                break;
            default:
                std::cin.clear();
                std::cout << "invalid choice. try again.\n";
                break;
        }
    }
    return 0;

}

// called by every packet
void packet_handler(u_char* param,
    const struct pcap_pkthdr* header,
    const u_char* pkt_data)
{
    
    parameters* params = reinterpret_cast<parameters*>(param);
    
    time_t local_tv_sec = header->ts.tv_sec;
    std::string timestr = epochToLocalTime(local_tv_sec);
    params->sesh->addPacket(std::move(std::make_unique<Packet>(const_cast<u_char*>(pkt_data), params->link_type, header->len)));
    std::cout << params->index;
    std::cout << " " << timestr << " len : " << static_cast<int>(header->len)<<" ";
    params->sesh->printPacketDesc(params->index);
    params->index++;
    std::cout << "\n\n\n";
}//note for later : use pcap_breakloop(adhandle) to stop the sniffing manualy
std::string epochToLocalTime(std::time_t epochTime) {
    std::tm timeInfo;

    // Use the secure version depending on the operating system
#if defined(_WIN32) || defined(_WIN64)
    localtime_s(&timeInfo, &epochTime); // Windows standard
#else
    localtime_r(&epochTime, &timeInfo); // POSIX/Linux/Mac standard
#endif

    char buffer[20];
    // Notice we now pass &timeInfo instead of a pointer returned by localtime
    std::strftime(buffer, sizeof(buffer), "%H:%M:%S", &timeInfo);

    return std::string(buffer);
}
