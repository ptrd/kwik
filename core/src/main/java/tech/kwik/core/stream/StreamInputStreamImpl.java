/*
 * Copyright © 2019, 2020, 2021, 2022, 2023, 2024, 2025, 2026 Peter Doornbosch
 *
 * This file is part of Kwik, an implementation of the QUIC protocol in Java.
 *
 * Kwik is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Lesser General Public License as published by the
 * Free Software Foundation, either version 3 of the License, or (at your option)
 * any later version.
 *
 * Kwik is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public License for
 * more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */
package tech.kwik.core.stream;

import tech.kwik.core.StreamClosedException;
import tech.kwik.core.frame.MaxStreamDataFrame;
import tech.kwik.core.frame.QuicFrame;
import tech.kwik.core.frame.StopSendingFrame;
import tech.kwik.core.frame.StreamFrame;
import tech.kwik.core.impl.TransportError;
import tech.kwik.core.log.Logger;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

import static tech.kwik.core.QuicConstants.TransportErrorCode.FINAL_SIZE_ERROR;
import static tech.kwik.core.QuicConstants.TransportErrorCode.FLOW_CONTROL_ERROR;
import static tech.kwik.core.QuicConstants.TransportErrorCode.FRAME_ENCODING_ERROR;

/**
 * Input stream for reading data received by the QUIC stream.
 */
class StreamInputStreamImpl extends StreamInputStream {

    protected static long waitForNextFrameTimeout = Long.MAX_VALUE;

    protected static final float receiverMaxDataIncrementFactor = 0.10f;

    private final QuicStreamImpl quicStream;
    private final Logger log;
    private volatile boolean closed;
    private volatile boolean reset;
    private volatile Thread blockingReaderThread;
    private final ReceiveBuffer receiveBuffer;
    // Guards the receive buffer and the flow control state that reading, receiving and closing change
    private final ReentrantLock receiveLock = new ReentrantLock();
    // Signalled (under receiveLock) when data is added, for a reader waiting for it
    private final Condition dataAdded = receiveLock.newCondition();
    private long lastCommunicatedMaxData;
    private final long receiverMaxDataIncrement;
    private long largestOffsetReceived;
    private long receiverFlowControlLimit;
    // Bytes of this stream already credited to the connection flow control: the bytes read, plus the bytes that
    // will never be read (because of a reset or an abort). Once the stream is done, this equals its final size.
    private long connectionCredited;
    private volatile boolean aborted;
    private volatile long finalSize = -1;
    // https://www.ietf.org/archive/id/draft-ietf-quic-reliable-stream-reset-07.html
    // "... a variant of stream resets that reliably delivers the beginning of a stream up to a sender-specified offset, communicated using the RESET_STREAM_AT frame."
    private volatile boolean resetAt;
    private volatile long resetAtReliableSize;
    // See closeInputAfterAbortOnce
    private final AtomicBoolean inputClosedAfterAbort = new AtomicBoolean(false);

    public StreamInputStreamImpl(QuicStreamImpl quicStream, long receiveBufferSize, ConnectionMemoryBudget connectionMemoryBudget, Logger log) {
        this.quicStream = quicStream;
        this.log = log;
        receiveBuffer = new ReceiveBufferImpl(receiveBufferSize, connectionMemoryBudget);

        receiverFlowControlLimit = receiveBufferSize;
        lastCommunicatedMaxData = receiverFlowControlLimit;
        receiverMaxDataIncrement = (long) (receiverFlowControlLimit * receiverMaxDataIncrementFactor);
    }

    /**
     * Adds data from a newly received frame to the stream.
     *
     * @param frame
     * @return the increase in largest offset received; note that this is not (bound by) the length of the frame data,
     *        as there can be gaps in the received data
     * @throws TransportError
     */
    long addDataFrom(StreamFrame frame) throws TransportError {
        // https://www.rfc-editor.org/rfc/rfc9000.html#final-size
        // "A receiver SHOULD treat receipt of data at or beyond the final size as an error of type FINAL_SIZE_ERROR,
        //  even after a stream is closed."
        if (finalSize >= 0 && frame.getUpToOffset() > finalSize) {
            throw new TransportError(FINAL_SIZE_ERROR);
        }
        // https://www.rfc-editor.org/rfc/rfc9000.html#final-size
        // "If a RESET_STREAM or STREAM frame is received indicating a change in the final size for the stream, an
        //  endpoint SHOULD respond with an error of type FINAL_SIZE_ERROR"
        if (finalSize >=0 && frame.isFinal() && frame.getUpToOffset() != finalSize) {
            throw new TransportError(FINAL_SIZE_ERROR);
        }
        if (frame.isFinal()) {
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-20.1
            // "FINAL_SIZE_ERROR (0x06): (...) an endpoint received a STREAM frame (...) containing a final size that
            //  was lower than the size of stream data that was already received,"
            if (frame.getUpToOffset() < largestOffsetReceived) {
                throw new TransportError(FINAL_SIZE_ERROR);
            }
            finalSize = frame.getUpToOffset();
        }

        // Under receiveLock, so an abort at the same time comes before (and the data is credited here) or after (and
        // the abort credits it).
        receiveLock.lock();
        try {
            if (!aborted && !closed && !reset) {
                if (frame.getUpToOffset() > receiverFlowControlLimit) {
                    log.error("Flow control error on stream " + quicStream.streamId + ": frame up to offset " + frame.getUpToOffset() + " exceeds flow control limit " + receiverFlowControlLimit);
                    throw new TransportError(FLOW_CONTROL_ERROR);
                }
                receiveBuffer.add(frame);
                long largestOffsetIncrease = Long.max(0, frame.getUpToOffset() - largestOffsetReceived);
                largestOffsetReceived = Long.max(largestOffsetReceived, frame.getUpToOffset());
                dataAdded.signalAll();
                return largestOffsetIncrease;
            }
            else if (closed && !aborted && !reset) {
                // Reading was aborted, so nothing will read these bytes. Count them (the peer counts
                // them against the connection limit) and credit them at once.
                long largestOffsetIncrease = Long.max(0, frame.getUpToOffset() - largestOffsetReceived);
                largestOffsetReceived = Long.max(largestOffsetReceived, frame.getUpToOffset());
                creditConnectionUpTo(largestOffsetReceived);
                if (finalSize >= 0) {
                    closeInputAfterAbortOnce();
                }
                return largestOffsetIncrease;
            }
            else {
                return 0;
            }
        }
        finally {
            receiveLock.unlock();
        }
    }

    long getCurrentReceiveOffset() {
        return largestOffsetReceived;
    }

    @Override
    public int available() throws IOException {
        long bytesAvailable = receiveBuffer.bytesAvailable();
        if (bytesAvailable > Integer.MAX_VALUE) {
            return Integer.MAX_VALUE;
        } else {
            return (int) bytesAvailable;
        }
    }

    // InputStream.read() contract:
    // - The value byte is returned as an int in the range 0 to 255.
    // - If no byte is available because the end of the stream has been reached, the value -1 is returned.
    // - This method blocks until input data is available, the end of the stream is detected, or an exception is thrown.
    @Override
    public int read() throws IOException {
        byte[] data = new byte[1];
        int bytesRead = read(data, 0, 1);
        if (bytesRead == 1) {
            return data[0] & 0xff;
        } else if (bytesRead < 0) {
            // End of stream
            return -1;
        } else {
            // Impossible
            throw new RuntimeException();
        }
    }

    // InputStream.read() contract:
    // - An attempt is made to read the requested number of bytes, but a smaller number may be read.
    // - This method blocks until input data is available, end of file is detected, or an exception is thrown.
    // - If requested number of bytes is greater than zero, an attempt is done to read at least one byte.
    // - If no byte is available because the stream is at end of file, the value -1 is returned;
    //   otherwise, at least one byte is read and stored into the given byte array.
    @Override
    public int read(byte[] buffer, int offset, int len) throws IOException {
        if (len == 0) {
            return 0;
        }
        Instant readAttemptStarted = Instant.now();
        long waitPeriod = waitForNextFrameTimeout;
        while (true) {
            try {
                blockingReaderThread = Thread.currentThread();

                receiveLock.lock();
                try {
                    // Under receiveLock: an abort or reset that discarded the data must not read as the end of the stream
                    if (aborted || closed || reset) {
                        throw new StreamClosedException(aborted ? "Connection closed" : closed ? "Stream closed" : "Stream reset by peer");
                    }
                    int bytesRead = receiveBuffer.read(ByteBuffer.wrap(buffer, offset, len));
                    if (bytesRead > 0) {
                        updateAllowedFlowControl(bytesRead);
                        if (resetAt && !reset && receiveBuffer.readOffset() >= resetAtReliableSize) {
                            // All reliable data has been delivered; now signal the reset.
                            reset = true;
                            quicStream.inputClosed();
                            receiveBuffer.discardAllData();
                        }
                        return bytesRead;
                    }
                    else if (bytesRead < 0) {
                        // End of stream
                        allDataRead();
                        return -1;
                    }

                    // Nothing read: block until bytes can be read, read timeout or abort
                    try {
                        dataAdded.await(waitPeriod, TimeUnit.MILLISECONDS);
                    }
                    catch (InterruptedException e) {
                        // Nothing to do here: read will be abort in next loop iteration with IOException
                    }
                }
                finally {
                    receiveLock.unlock();
                }

                if (receiveBuffer.bytesAvailable() == 0) {
                    long waited = Duration.between(readAttemptStarted, Instant.now()).toMillis();
                    if (waited > waitForNextFrameTimeout) {
                        throw new SocketTimeoutException("Read timeout on stream " + quicStream.streamId + "; read up to " + receiveBuffer.readOffset());
                    }
                    else {
                        waitPeriod = Long.max(1, waitForNextFrameTimeout - waited);
                    }
                }
            }
            finally {
                blockingReaderThread = null;
                Thread.interrupted();  // clear the wakeup interrupt (if any); it was only meant to unblock this reader
            }
        }
    }

    private void allDataRead() {
        quicStream.inputClosed();
    }

    @Override
    public void close() throws IOException {
        // Note that QUIC specification does not define application protocol error codes.
        // By absence of an application specified error code, the arbitrary code 0 is used.
        abortReading(0);
    }

    void abortReading(long errorCode) {
        // https://www.rfc-editor.org/rfc/rfc9000.html#name-operations-on-streams
        // "abort reading of the stream and request closure, possibly resulting in a STOP_SENDING frame (Section 19.5)."
        // https://www.rfc-editor.org/rfc/rfc9000.html#name-solicited-state-transitions
        // "If an application is no longer interested in the data it is receiving on a stream, it can abort reading the
        //  stream and specify an application error code.
        //  If the stream is in the "Recv" or "Size Known" state, the transport SHOULD signal this by sending a
        //  STOP_SENDING frame to prompt closure of the stream in the opposite direction. This typically indicates that
        //  the receiving application is no longer reading data it receives from the stream, but it is not a guarantee
        //  that incoming data will be ignored."
        // Under receiveLock, so that a read, a received frame or a reset at the same time comes either before or after
        // the abort, and the abort's credit and close neither repeat nor miss theirs.
        receiveLock.lock();
        try {
            if (closed || aborted) {
                // A second abort (or close after abort) must not credit the same bytes twice.
                return;
            }
            if (!receiveBuffer.allDataReceived()) {
                quicStream.connection.send(new StopSendingFrame(quicStream.quicVersion, quicStream.streamId, errorCode), this::retransmitStopInput, true);
            }
            closed = true;
            receiveBuffer.discardAllData();
            if (!reset) {
                // Nothing will read the rest: credit all that is counted (up to the final size when known; after a
                // RESET_STREAM_AT that is what is left of its reliable part, as it credited the bytes above it).
                creditConnectionUpTo(finalSize >= 0 ? finalSize : largestOffsetReceived);
                if (finalSize >= 0) {
                    closeInputAfterAbortOnce();
                }
                // else: stay registered until the FIN or RESET_STREAM gives the final size; addDataFrom and
                // terminate credit what arrives until then and close the input.
            }
            // else: terminate() already credited what the reset left unread and closed the input.
        }
        finally {
            receiveLock.unlock();
        }
        interruptBlockingReader();
    }

    private void retransmitStopInput(QuicFrame lostFrame) {
        assert (lostFrame instanceof StopSendingFrame);

        if (!receiveBuffer.allDataReceived()) {
            quicStream.connection.send(lostFrame, this::retransmitStopInput);
        }
    }

    private void updateAllowedFlowControl(int bytesRead) {
        // Slide flow control window forward (with as many bytes as are read)
        receiverFlowControlLimit += bytesRead;
        connectionCredited += bytesRead;
        quicStream.updateConnectionFlowControl(bytesRead);
        // Avoid sending flow control updates with every single read; check diff with last send max data
        if (receiverFlowControlLimit - lastCommunicatedMaxData > receiverMaxDataIncrement) {
            quicStream.connection.send(new MaxStreamDataFrame(quicStream.streamId, receiverFlowControlLimit), this::retransmitMaxData, true);
            lastCommunicatedMaxData = receiverFlowControlLimit;
        }
    }

    private void retransmitMaxData(QuicFrame lostFrame) {
        quicStream.connection.send(new MaxStreamDataFrame(quicStream.streamId, receiverFlowControlLimit), this::retransmitMaxData);
        quicStream.log.recovery("Retransmitted max stream data, because lost frame " + lostFrame);
    }

    /**
     *
     * @param errorCode
     * @param finalSizeOfReset
     * @return the increase of the largest offset given the final size of the reset frame.
     * @throws TransportError
     */
    long terminate(long errorCode, long finalSizeOfReset) throws TransportError {
        // https://www.rfc-editor.org/rfc/rfc9000.html#final-size
        // "If a RESET_STREAM or STREAM frame is received indicating a change in the final size for the stream, an
        //  endpoint SHOULD respond with an error of type FINAL_SIZE_ERROR"
        if (this.finalSize >=0 && finalSizeOfReset != this.finalSize) {
            throw new TransportError(FINAL_SIZE_ERROR);
        }
        if (finalSizeOfReset < largestOffsetReceived) {
            // https://www.rfc-editor.org/rfc/rfc9000.html#final-size
            // "A receiver SHOULD treat receipt of data at or beyond the final size as an error of type FINAL_SIZE_ERROR,
            //  even after a stream is closed."
            throw new TransportError(FINAL_SIZE_ERROR);
        }
        long increment = finalSizeOfReset - largestOffsetReceived;

        if (finalSize < 0) {
            finalSize = finalSizeOfReset;
        }
        // Under receiveLock, so an abort at the same time comes before (and this ends its reading) or after (and it
        // finds the stream reset): the input is closed and its bytes credited once.
        receiveLock.lock();
        try {
            if (!aborted && !closed && !reset) {
                reset = true;
                receiveBuffer.discardAllData();
                interruptBlockingReader();
                quicStream.inputClosed();
                // The bytes that will not be read by the application (due to the reset), but that do occupy space in the
                // flow control window.
                creditConnectionUpTo(finalSize);
            }
            else if (closed && !aborted && !reset) {
                finishAbortedReading(finalSizeOfReset);
            }
        }
        finally {
            receiveLock.unlock();
        }
        return increment;
    }

    long terminateAt(long errorCode, long finalSizeOfReset, long reliableSize) throws TransportError {
        // https://www.ietf.org/archive/id/draft-ietf-quic-reliable-stream-reset-07.html
        // "As stated in Section 4.5 of [RFC9000], the final size for a stream cannot change once it is known. If a frame
        //  is received indicating a change in the final size for the stream, an endpoint SHOULD respond with an error of
        //  type FINAL_SIZE_ERROR."
        if (this.finalSize >= 0 && finalSizeOfReset != this.finalSize) {
            throw new TransportError(FINAL_SIZE_ERROR);
        }
        if (finalSizeOfReset < largestOffsetReceived) {
            throw new TransportError(FINAL_SIZE_ERROR);
        }
        if (reliableSize > finalSizeOfReset) {
            throw new TransportError(FRAME_ENCODING_ERROR, "RESET_STREAM_AT: Reliable Size exceeds Final Size");
        }

        long largestOffsetIncrement = 0;
        if (finalSize < 0) {
            finalSize = finalSizeOfReset;
            largestOffsetIncrement = finalSize - largestOffsetReceived;
        }

        // Under receiveLock, so an abort at the same time comes before (and this ends its reading) or after (and it
        // finds the stream reset): the input is closed and its bytes credited once.
        receiveLock.lock();
        try {
            if (!aborted && !closed && !reset) {
                // https://www.ietf.org/archive/id/draft-ietf-quic-reliable-stream-reset-07.html#section-5.2
                // "When receiving a RESET_STREAM_AT frame with a lower Reliable Size, the receiver only needs to provide
                //  data up the lower Reliable Size to the application. "
                if (!resetAt || reliableSize < resetAtReliableSize) {
                    resetAtReliableSize = reliableSize;
                    resetAt = true;
                }

                receiveBuffer.discardDataBeyond(reliableSize);

                // Return flow control credits for bytes above the reliable size that were counted but won't be consumed:
                // all of the final size, but for the reliable bytes still to be read (which reads credit).
                long stillToRead = Long.max(0, resetAtReliableSize - receiveBuffer.readOffset());
                creditConnectionUpTo(finalSizeOfReset - stillToRead);

                // If the application has already read past reliableSize, signal the reset immediately.
                if (receiveBuffer.readOffset() >= resetAtReliableSize) {
                    reset = true;
                    interruptBlockingReader();
                    quicStream.inputClosed();
                    receiveBuffer.discardAllData();
                }
            }
            else if (closed && !aborted && !reset) {
                finishAbortedReading(finalSizeOfReset);
            }
        }
        finally {
            receiveLock.unlock();
        }
        return largestOffsetIncrement;
    }

    /**
     * A reset (RESET_STREAM or RESET_STREAM_AT) of a stream whose reading was aborted: nothing will read its data, so
     * credit the connection flow control up to the final size, and close the input now that the final size is known.
     * Called under receiveLock.
     */
    private void finishAbortedReading(long finalSizeOfReset) {
        assert receiveLock.isHeldByCurrentThread();
        reset = true;
        largestOffsetReceived = Long.max(largestOffsetReceived, finalSizeOfReset);
        creditConnectionUpTo(finalSize);
        closeInputAfterAbortOnce();
    }

    /**
     * Credits the connection flow control with what this stream has not credited yet of its first [total] bytes, so
     * that no byte is credited twice, whichever of read, reset, reset-at and abort credit it.
     */
    private void creditConnectionUpTo(long total) {
        assert receiveLock.isHeldByCurrentThread();
        long owed = total - connectionCredited;
        if (owed > 0) {
            connectionCredited = total;
            quicStream.updateConnectionFlowControl(owed);
        }
    }

    void abort() {
        aborted = true;
        receiveBuffer.discardAllData();
        interruptBlockingReader();
    }

    /**
     * After an aborted read, the input is closed once its final size is known. Only once: for a
     * stream the peer opened, closing it lets the peer open another.
     */
    private void closeInputAfterAbortOnce() {
        if (inputClosedAfterAbort.compareAndSet(false, true)) {
            quicStream.inputClosed();
        }
    }

    private void interruptBlockingReader() {
        Thread blockingReader = blockingReaderThread;
        if (blockingReader != null) {
            blockingReader.interrupt();
        }
    }
}
