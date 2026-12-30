using System.Net;
using SplitVPN.Core.Networking;
using Xunit;

namespace SplitVPN.Tests;

public sealed class DnsPacketCodecTests
{
    private static byte[] BuildQueryPacket(string domain, ushort qtype)
    {
        var bytes = new List<byte>
        {
            0x12, 0x34, // ID
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00  // ARCOUNT=0
        };
        foreach (var label in domain.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
        }
        bytes.Add(0x00);
        bytes.Add((byte)(qtype >> 8));
        bytes.Add((byte)(qtype & 0xFF));
        bytes.Add(0x00);
        bytes.Add(0x01); // IN
        return bytes.ToArray();
    }

    [Fact]
    public void TryParseQuery_ParsesDomainAndType()
    {
        var query = BuildQueryPacket("animego.me", DnsPacketCodec.TypeA);
        bool ok = DnsPacketCodec.TryParseQuery(query, out var id, out var qname, out var qtype);

        Assert.True(ok);
        Assert.Equal(0x1234, id);
        Assert.Equal("animego.me", qname);
        Assert.Equal(DnsPacketCodec.TypeA, qtype);
    }

    [Fact]
    public void ExtractIpv4Answers_HandlesCompressionPointer()
    {
        var query = BuildQueryPacket("animego.me", DnsPacketCodec.TypeA);
        var resp = query.ToList();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[7] = 0x01; // ANCOUNT=1

        // Answer section with compression pointer to offset 12 (0xC00C)
        resp.AddRange([0xC0, 0x0C]);
        resp.AddRange([0x00, 0x01]); // Type A
        resp.AddRange([0x00, 0x01]); // Class IN
        resp.AddRange([0x00, 0x00, 0x00, 0x3C]); // TTL 60
        resp.AddRange([0x00, 0x04]); // RDLENGTH 4
        resp.AddRange([185, 178, 208, 182]);

        var ips = DnsPacketCodec.ExtractIpv4Answers(resp.ToArray());
        Assert.Single(ips);
        Assert.Equal(IPAddress.Parse("185.178.208.182"), ips[0]);
    }

    [Fact]
    public void BuildEmptyNoErrorResponse_ReturnsValidEmptyResponse()
    {
        var query = BuildQueryPacket("discord.com", DnsPacketCodec.TypeAAAA);
        var resp = DnsPacketCodec.BuildEmptyNoErrorResponse(query);

        Assert.Equal(query.Length, resp.Length);
        Assert.Equal(0x81, resp[2]);
        Assert.Equal(0x80, resp[3]);
        Assert.Equal(0, resp[7]); // ANCOUNT=0
    }

    [Fact]
    public void BuildAQuery_RoundTripsThroughTryParseQuery()
    {
        var query = DnsPacketCodec.BuildAQuery("cloudflare.com", 0x5153);
        bool ok = DnsPacketCodec.TryParseQuery(query, out var id, out var qname, out var qtype);

        Assert.True(ok);
        Assert.Equal(0x5153, id);
        Assert.Equal("cloudflare.com", qname);
        Assert.Equal(DnsPacketCodec.TypeA, qtype);
        Assert.Equal(0x01, query[2]); // RD=1
    }
}
