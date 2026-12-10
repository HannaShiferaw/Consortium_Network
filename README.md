I wanted a small working version of the coffee consortium network, so I built this one. There are three nodes — Exporter, ECTA and CBE — and each one has its own key. When one node sends a message, it signs it, and the node that gets it checks the signature before it believes it. If even one letter was changed on the way, the check fails.

The first version I had could not do that, because every node made a new key each time it started, while the others still held the old public key. Here the keys are saved in files, so they stay the same, and the messages are saved too, so they are still there after a restart.

To run it, start it with go run, then open the exporter page in your browser and send a message to ECTA. You can also run the whole story at once with go run and the word demo, which sends a message from the exporter to ECTA, then from ECTA to CBE, then back from CBE to the exporter, and checks each one.

This is a small demo of signed messages between three nodes. It is not a real Hyperledger Fabric network and it does not talk to a bank, but the signing and checking are real.
