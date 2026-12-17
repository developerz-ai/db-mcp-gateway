//! How traffic reaches pods.

use super::Shape::{self, Each, Fields, Value as V};
use super::{LIST, SELECTOR, VALUES};

pub(super) const SERVICE: &[(&str, Shape)] = &[
    (
        "spec",
        Fields(&[
            ("type", V),
            ("clusterIP", V),
            ("externalName", V),
            ("selector", VALUES),
            (
                "ports",
                Each(&Fields(&[
                    ("name", V),
                    ("port", V),
                    ("targetPort", V),
                    ("nodePort", V),
                    ("protocol", V),
                ])),
            ),
        ]),
    ),
    (
        "status",
        Fields(&[(
            "loadBalancer",
            Fields(&[("ingress", Each(&Fields(&[("ip", V), ("hostname", V)])))]),
        )]),
    ),
];

const ADDRESSES: Shape = Each(&Fields(&[
    ("ip", V),
    ("nodeName", V),
    ("targetRef", Fields(&[("kind", V), ("name", V)])),
]));

pub(super) const ENDPOINTS: &[(&str, Shape)] = &[(
    "subsets",
    Each(&Fields(&[
        ("addresses", ADDRESSES),
        ("notReadyAddresses", ADDRESSES),
        (
            "ports",
            Each(&Fields(&[("name", V), ("port", V), ("protocol", V)])),
        ),
    ])),
)];

/// Hosts and backends; a path is left out with every other path.
pub(super) const INGRESS: &[(&str, Shape)] = &[(
    "spec",
    Fields(&[
        ("ingressClassName", V),
        ("tls", Each(&Fields(&[("hosts", LIST), ("secretName", V)]))),
        (
            "rules",
            Each(&Fields(&[
                ("host", V),
                (
                    "http",
                    Fields(&[(
                        "paths",
                        Each(&Fields(&[
                            ("pathType", V),
                            (
                                "backend",
                                Fields(&[(
                                    "service",
                                    Fields(&[
                                        ("name", V),
                                        ("port", Fields(&[("name", V), ("number", V)])),
                                    ]),
                                )]),
                            ),
                        ])),
                    )]),
                ),
            ])),
        ),
    ]),
)];

const PEERS: Shape = Each(&Fields(&[
    ("podSelector", SELECTOR),
    ("namespaceSelector", SELECTOR),
    ("ipBlock", Fields(&[("cidr", V), ("except", LIST)])),
]));

const POLICY_PORTS: Shape = Each(&Fields(&[("protocol", V), ("port", V), ("endPort", V)]));

pub(super) const NETWORK_POLICY: &[(&str, Shape)] = &[(
    "spec",
    Fields(&[
        ("podSelector", SELECTOR),
        ("policyTypes", LIST),
        (
            "ingress",
            Each(&Fields(&[("from", PEERS), ("ports", POLICY_PORTS)])),
        ),
        (
            "egress",
            Each(&Fields(&[("to", PEERS), ("ports", POLICY_PORTS)])),
        ),
    ]),
)];
