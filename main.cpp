#include <iostream>
#include <ostream>

#include "src/DSA.h"

int main()
{
    DSA dsa;
    tuple<ll, ll, ll, ll> publicKey = dsa.getPublicKey();
    ll privateKey = dsa.getPrivateKey();
    ll HM = 66666;
    const pair<ll, ll> signature = DSA::sign(publicKey, privateKey, HM);
    if (DSA::verify(publicKey, HM, signature)) {
        cout << "Signature is valid" << endl;
    }else {
        cout << "Signature is invalid" << endl;
    }
}
