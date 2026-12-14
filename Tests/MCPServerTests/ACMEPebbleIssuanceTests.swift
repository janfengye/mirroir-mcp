/*
 * Copyright 2026 Async-IO.org
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy of
 * the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations under
 * the License.
 */
// ABOUTME: End to end against a real Pebble: its validator dials the in-test relay, the tunnel carries the stream,
// ABOUTME: the ALPN router sends it to the challenge responder, Pebble validates it and issues a certificate.

import CryptoKit
import XCTest
@testable import mirroir_mcp

final class ACMEPebbleIssuanceTests: XCTestCase {

    /// Everything between Pebble and the Mac: the in-test relay, the tunnel, the router and the responder.
    private struct Path {
        let hostname: String
        let pebble: PebbleHarness
        let relay: RelayLoopbackServer
        let clientSide: InTestRelayClientSide
        let tunnel: RelayTunnelClient
        let routes: RelayStreamRoutes
        let responder: ACMEChallengeResponder

        func stop() {
            responder.stop()
            tunnel.stop()
            relay.stop()
            clientSide.stop()
            pebble.stop()
            pebble.certificates.remove()
        }
    }

    /// A device name Pebble's resolver answers with loopback by itself (RFC 6761 section 6.3).
    private static func deviceHostname() -> String {
        let alphabet = Array("abcdefghijklmnopqrstuvwxyz234567")
        return String((0..<16).map { _ in alphabet[Int.random(in: 0..<alphabet.count)] }) + ".localhost"
    }

    private func makePath() throws -> Path {
        let hostname = Self.deviceHostname()
        let key = InMemoryDeviceKey()
        let control = InTestRelayControlSide(enrolled: key, deviceHostname: hostname)
        // Pebble's resolver answers *.localhost with ::1 first, so the relay's client side listens there.
        let clientSide = try InTestRelayClientSide(deviceHostname: hostname, host: "::1")
        let relay = try RelayLoopbackServer { connection in
            clientSide.attach(connection)
            connection.onFrame = { frame, connection in
                if !control.handle(frame, connection) { clientSide.handle(frame) }
            }
        }
        let routes = RelayStreamRoutes()
        let setup = RelayTunnelSetup(
            endpoint: try RelayEndpoint(relay.url), key: key,
            dependencies: .init(dialer: try RelayWebSocketDialer(trustedCAFile: relay.rootFile),
                                localTarget: RelayALPNRoutingTarget(routes: routes, relayed: RelayedPeers()),
                                scheduler: RelaySystemScheduler()),
            proxyHeader: true, random: { $0.upperBound })
        let tunnel = RelayTunnelClient(setup: setup) { _ in }
        tunnel.start()
        let deadline = Date().addingTimeInterval(15)
        while !control.isReady, Date() < deadline { usleep(10_000) }
        XCTAssertTrue(control.isReady, "the tunnel did not come up")
        let pebble = try PebbleHarness(tlsPort: clientSide.port)
        let responder = ACMEChallengeResponder(onPort: { routes.setChallenge($0) })
        return Path(hostname: hostname, pebble: pebble, relay: relay, clientSide: clientSide, tunnel: tunnel,
                    routes: routes, responder: responder)
    }

    private func client(_ path: Path, key: P256.Signing.PrivateKey = P256.Signing.PrivateKey()) throws -> ACMEClient {
        ACMEClient(directoryURL: path.pebble.directoryURL, accountKey: key,
                   transport: try ACMEURLSessionTransport(trustedCAFile: path.pebble.trustedCAFile))
    }

    func testPebbleValidatesTheChallengeThroughTheTunnelAndIssues() throws {
        let path = try makePath()
        defer { path.stop() }
        let client = try client(path)
        let session = ACMEOrderSession(log: { _ in })
        let issued: ACMEIssuance.Issued
        do {
            issued = try ACMEIssuance.run(.init(hostname: path.hostname, agreeToTerms: true, contact: nil, replaces: nil),
                                          client: client, responder: path.responder, session: session)
        } catch {
            XCTFail("issuance failed: \(error.localizedDescription)\nPebble log:\n\(path.pebble.log)")
            return
        }
        XCTAssertTrue(TLSListener.covers(issued.identity.leaf, host: path.hostname))
        XCTAssertGreaterThan(issued.notAfter, Date())
        XCTAssertEqual(session.snapshot.phase, .issued)
        // Pebble's own validator did the work, through the relay's port.
        let log = path.pebble.log
        XCTAssertTrue(log.contains("set VALID by completed challenge"), log)
        XCTAssertTrue(log.contains("Issued certificate serial"), log)
        // The validator's streams went through the in-test relay as TLS handshakes.
        XCTAssertEqual(path.clientSide.copied.fromClients.first, 0x16)
        // The responder is gone once the authorization is over: acme-tls/1 is refused again.
        XCTAssertNil(path.routes.challenge)
        // Pebble offers renewal information for what it issued.
        let certificateID = try XCTUnwrap(ACMECertificateID.of(issued.leaf))
        let window = try XCTUnwrap(try client.renewalInfo(certificateID: certificateID))
        XCTAssertLessThan(window.suggestedWindow.start, issued.notAfter)
        print("Pebble validation log:\n" + log.split(separator: "\n")
            .filter { $0.contains("validation") || $0.contains("VALID") || $0.contains("Issued") }
            .joined(separator: "\n"))
    }
}
