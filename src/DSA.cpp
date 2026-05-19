//
// Created by wh on 2026/5/19.
//

#include "DSA.h"
#include <random>
#include <chrono>

ll DSA::ex_gcd(const ll &a, const ll &b, ll &x, ll &y) {
    if (b == 0) {
        x = 1, y = 0;
        return a;
    }
    ll x_1, y_1;
    const ll g = ex_gcd(b, a % b, x_1, y_1);

    x = y_1;
    y = x_1 - (a / b) * y_1;

    return g;
}

ll DSA::getReverse(const ll &a, const ll &b) {
    ll x = 0, y = 0;
    ex_gcd(a, b, x, y);
    return (x % b + b) % b;
}

ll DSA::quick_mil(const ll &a, const ll &b, const ll &m) {
    ll res = 0;
    ll a_temp = a % m;
    ll b_temp = b;
    while (b_temp > 0) {
        if (b_temp & 1) {
            res = (res + a_temp) % m;
        }
        a_temp = (a_temp * 2) % m;
        b_temp >>= 1;
    }
    return res;
}

ll DSA::quick_pow(const ll &a, const ll &b, const ll &m) {
    ll res = 1;
    ll a_temp = a % m;
    ll b_temp = b;
    while (b_temp > 0) {
        if (b_temp & 1) {
            res = quick_mil(res, a_temp, m);
        }
        a_temp = quick_mil(a_temp, a_temp, m);
        b_temp >>= 1;
    }
    return res;
}

bool DSA::RabinMiller(const ll &p, const ll &a) {
    ll d = p - 1;
    ll r = 0;
    while ((d & 1) == 0) {
        d >>= 1;
        r++;
    }
    ll k = quick_pow(a, d, p);
    if (k == 1 || k == 0) {
        return true;
    }
    for (ll i = 0; i < r; i++) {
        if (k == p - 1) {
            return true;
        }
        k = quick_pow(k, 2, p);
    }
    return false;
}

bool DSA::isPrime(const ll &p) {
    if (p < 3) {
        return p == 2;
    }
    if (p % 2 == 0) {
        return false;
    }
    bool prime_Flag = true;
    for (ll Jim_Sinclair[] = {2, 325, 9375, 28178, 450775, 9780504, 1795265022}; ll a: Jim_Sinclair) {
        prime_Flag &= RabinMiller(p, a);
        if (!prime_Flag) {
            return false;
        }
    }
    return true;
}

ll DSA::getPrimeNum() {
    std::mt19937 generator(std::chrono::steady_clock::now().time_since_epoch().count());
    while (true) {
        if (ll random = generator(); isPrime(random)) {
            return random;
        }
    }
}

void DSA::genPublicArgs() {
    const ll p = getPrimeNum();
    ll q;
    ll i = 2;
    while (true) {
        q = (p - 1) % i;
        if (isPrime(q)) {
            break;
        }
        i++;
    }
    std::mt19937 generator(std::chrono::steady_clock::now().time_since_epoch().count());
    const ll h = 2 + generator() % (p - 3);
    const ll g = quick_pow(h, (p - 1) / q, p);
    const ll x = generator() % q;
    const ll y = quick_pow(g, x, p);
    this->arg_p = p;
    this->arg_q = q;
    this->arg_g = g;
    this->arg_x = x;
    this->arg_y = y;
}

tuple<ll, ll, ll, ll> DSA::getPublicKey() {
    return {this->arg_p, this->arg_q, this->arg_g, this->arg_y};
}

ll DSA::getPrivateKey() const {
    return this->arg_x;
}

DSA::DSA() {
    genPublicArgs();
}

pair<ll, ll> DSA::sign(const tuple<ll, ll, ll, ll> &publicKey, const ll &privateKey, const ll &HM) {
    std::mt19937 generator(std::chrono::steady_clock::now().time_since_epoch().count());
    ll k=0;
    ll k_=0;
    do {
        k = 1 + generator() % (get<1>(publicKey) - 1);
        k_ = getReverse(k, get<1>(publicKey));
    }while (quick_mil(k, k_, get<1>(publicKey))!=1);
    const ll r = quick_pow(quick_pow(get<2>(publicKey), k, get<0>(publicKey)), 1, get<1>(publicKey));
    const ll s = quick_mil(k_, (HM + privateKey * r), get<1>(publicKey));
    return {r, s};
}

bool DSA::verify(const tuple<ll, ll, ll, ll> &publicKey, const ll &HM, const pair<ll, ll> &sign) {
    ll p = get<0>(publicKey);
    ll q = get<1>(publicKey);
    ll g = get<2>(publicKey);
    ll y = get<3>(publicKey);
    ll r = sign.first;
    ll s = sign.second;
    ll w = getReverse(s, q);

    ll u1 = quick_mil(HM, w, q);
    ll u2 = quick_mil(r, w, q);
    ll v = quick_mil(quick_mil(quick_pow(g, u1, p),quick_pow(y, u2, p),p),1,q);
    if (v==r) {
        return true;
    }
    return false;
}
