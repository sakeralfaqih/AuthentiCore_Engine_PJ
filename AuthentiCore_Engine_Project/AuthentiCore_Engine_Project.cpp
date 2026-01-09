// AuthentiCore_Engine_Project.cpp : This file contains the 'main' function. Program execution begins and ends there.
//

#include <iostream>
#include "SecurityManager.h"

int main()
{

    std::cout << SecurityManager::GenerateHandshakeToken();

    getchar();
     
}

