//
// Created by wh on 2026/5/19.
//

#ifndef SIMPLE_DSA_DSA_H
#define SIMPLE_DSA_DSA_H
#include <tuple>
using namespace std;
typedef unsigned long long ll;

class DSA {
public:
    DSA();
    tuple<ll, ll, ll, ll> getPublicKey();
    [[nodiscard]] ll getPrivateKey() const;
    static pair<ll, ll> sign(const tuple<ll, ll, ll, ll> &publicKey, const ll &privateKey, const ll &HM);
    static bool verify(const tuple<ll, ll, ll, ll> &publicKey, const ll &HM, const pair<ll, ll> &sign);
private:
    static ll ex_gcd(const ll &a, const ll &b, ll &x, ll &y);
    static ll getReverse(const ll &a, const ll &b);
    static ll quick_pow(const ll &a, const ll &b, const ll &m);
    static ll quick_mil(const ll &a, const ll &b, const ll &m);
    static ll getPrimeNum();
    static bool RabinMiller(const ll &p, const ll &a);
    static bool isPrime(const ll &p);
    void genPublicArgs();

    ll arg_p = 0;
    ll arg_q = 0;
    ll arg_g = 0;
    ll arg_y = 0;
    ll arg_x = 0;
};


#endif //SIMPLE_DSA_DSA_H
