export interface IPeer {
    addr: string;
    addrlocal: string;
    hostname: string;
    hostname_verified: boolean;
    network: string;
    protocol: string;
    inbound: boolean;
    reputation: number;
    bytessent: number;
    bytesrecv: number;
    objsent: number;
    objrecv: number;
    createtime: number;
}
