# Database ER diagram

The application creates this schema programmatically in SQLite at startup. The diagram is Mermaid source and can be rendered in Mermaid-compatible Markdown viewers.

```mermaid
erDiagram
  USERS o|--o{ EXAMS : assigned_to
  COURSES ||--o{ EXAMS : contains
  EXAMS ||--o{ RUBRICS : defines
  EXAMS ||--o{ SLOTS : schedules
  USERS ||--o{ SLOTS : conducts
  USERS ||--o{ BOOKINGS : makes
  SLOTS ||--o{ BOOKINGS : receives
  BOOKINGS ||--o| EVALUATIONS : receives
  EVALUATIONS ||--o{ SCORES : contains
  RUBRICS ||--o{ SCORES : scored_against

  USERS {
    int id PK
    string name
    string email UK
    string password_hash
    string role
    string status
    string contact
    string department
  }
  COURSES {
    int id PK
    string code UK
    string name
    string description
    string status
  }
  EXAMS {
    int id PK
    int course_id FK
    int examiner_id FK
    string name
    string type
    int duration
    float max_marks
    date slot_start
    date slot_end
    date booking_start
    date booking_end
    string status
  }
  RUBRICS {
    int id PK
    int exam_id FK
    string criterion
    float max_marks
    float weightage
    string description
  }
  SLOTS {
    int id PK
    int exam_id FK
    int examiner_id FK
    date date
    time start_time
    time end_time
    int capacity
    string status
  }
  BOOKINGS {
    int id PK
    int student_id FK
    int slot_id FK
    datetime booked_at
    string status
  }
  EVALUATIONS {
    int id PK
    int booking_id FK
    string remarks
    boolean published
    datetime updated_at
  }
  SCORES {
    int id PK
    int evaluation_id FK
    int rubric_id FK
    float score
  }
```

`USERS.role` is `admin`, `examiner`, or `student`; Admin and examiner profiles share the users table. Booking records are retained when cancelled so students' examination history is preserved.
