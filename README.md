# Secure Memory Isolation System Simulator

This is a visually professional, cybersecurity-themed React web application that demonstrates Operating System memory protection concepts, including process management, page table translation, and interactive attack simulations.

## Workflow Mechanism

Imagine the whole system as an **office building** where different people are trying to access different rooms, and there's a strict security system in place.

### 1. User Interface (Dashboard) - *The Security Control Room*
This is the screen you interact with as the Chief Security Officer.
*   **Protection Toggles:** Control panel to turn security features on or off. 
*   **Attack Simulator:** Hire a "fake burglar" to test your own security. Simulate bad guys trying to break into restricted areas.
*   **Audit Log Viewer:** The security camera feed and logbook. Records everything that happens.

### 2. Kernel Simulation (Process Manager) - *The Office Manager*
The Kernel sets up the office for new employees.
*   **Process Initialization:** A new program starts running (like a new employee arriving).
*   **Memory Allocation:** The manager assigns the new employee an office or desk.
*   **Base/Limit Assignment:** The manager gives the employee a keycard for specific rooms. (Base = starting room, Limit = how far they can go).

### 3. Memory Management Unit (MMU) - *The Strict Security Guard*
The automated security checkpoint at every door. It checks every read/write request.
*   **Access Request:** An employee swipes their badge to enter a room.
*   **Base/Limit Valid?:** The guard checks if the room is within their assigned area. If **No**: Segmentation Fault! If **Yes**: Proceed to next check.
*   **Write Permitted?:** The guard checks if they are allowed to change things (write) or just look (read). If **No**: Protection Fault! If **Yes**: Fully cleared.
*   **Address Translation:** The guard tells them the actual, physical room number.

### 4. Physical Memory - *The Actual Office Rooms*
*   **Page Tables & Frames:** This is the physical hardware. Once cleared, they can interact with the real physical stuff stored here.

## Running Locally

1. Install dependencies:
   ```bash
   npm install
   ```
2. Start the development server:
   ```bash
   npm run dev
   ```
