#include <algorithm>
#include <vector>
#include <iostream>
#include <thread>
int main() {
    std::vector<int> v{3,1,2};
    std::thread t([&]{std::sort(v.begin(), v.end());});
    t.join();
    if (v != std::vector<int>{1,2,3}) return 1;
    try { throw v.at(2); }
    catch (int n) { std::cout << n << '\n'; }
}
