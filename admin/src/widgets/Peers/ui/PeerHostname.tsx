import { memo } from 'react';
import { Tooltip } from 'antd';
import { QuestionCircleOutlined } from '@ant-design/icons';

import type { IPeer } from '@/entities/Peer';

import cls from './Peers.module.css';

interface PeerHostnameProps {
    peer: IPeer;
}

export const PeerHostname = memo(function PeerHostname({ peer }: PeerHostnameProps) {
    if (!peer.hostname) return null;

    return (
        <div className={cls.hostname}>
            {!peer.hostname_verified && (
                <Tooltip title="Unverified: announced by the peer, not confirmed by DNS">
                    <QuestionCircleOutlined className={cls.hostnameUnverified}/>
                </Tooltip>
            )}
            <span title={peer.hostname}>{peer.hostname}</span>
        </div>
    );
});
